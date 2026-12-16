"""Run with python3 scripts/check-invariants.py and Z3 on PATH.

SMT-LIB models of single transitions. A SAT witness refutes the stated
implication. UNSAT checks the implication for all inputs in the model.
These are abstractions, not proofs that Rust / WebView / macOS refine them.
"""
from subprocess import run


def check(name, declarations, violation, witness=False):
    expected = "sat" if witness else "unsat"
    model = "(get-model)" if witness else ""
    result = run(
        ["z3", "-in"], text=True, capture_output=True, check=True,
        input=f"{declarations}\n(assert {violation})\n(check-sat)\n{model}\n",
    )
    if result.stdout.splitlines()[0] != expected or result.stderr:
        raise RuntimeError((name, result.stdout, result.stderr))
    print(name, result.stdout.strip())


def variables(sort, names):
    return "\n".join(f"(declare-const {n} {sort})" for n in names.split())


# I3. One arbitrary selected service. External changes *between* the read and
# write are deliberately excluded and modeled separately below.
owner = variables("Bool", "selected tracked externalChange")
owner += variables("Int", "liveId savedId live written requested thirdParty")
owner += """
(define-fun owns () Bool (and tracked (= savedId liveId) (= written live)))
(define-fun automatic () Int (ite (and selected owns) requested live))
(define-fun manual () Int (ite selected requested live))
(define-fun observed () Int (ite externalChange thirdParty live))
"""
check("I3 selection alone", owner,
      "(and tracked (distinct written live) (distinct manual live))", True)
check("I3 automatic ownership", owner, """
    (and (distinct automatic live)
         (or (not tracked) (distinct savedId liveId) (distinct written live)))""")
check("I3 residual concurrent write", owner,
      "(and selected owns externalChange (distinct observed written) (distinct automatic observed))", True)

# I4. An Active proxy alone is insufficient for routing through a user kernel.
runtime = variables("Bool", "active running handle tun") + variables("Int", "proxyPort mixedPort")
runtime += """
(assert (and (<= 1 proxyPort 65535) (<= 1 mixedPort 65535)))
(define-fun ready () Bool (and running handle))
(define-fun routed () Bool (or tun (and active ready (= proxyPort mixedPort))))
"""
check("I4 mismatched proxy port", runtime,
      "(and (not tun) active ready (not (= proxyPort mixedPort)))", True)
check("I4 user routing", runtime, """
    (and routed (not tun)
        (or (not active) (not running) (not handle) (distinct proxyPort mixedPort)))""")

# I5. Base b=0. Reject before subtract/append could wrap (unsigned usize).
buf = variables("(_ BitVec 64)", "b c") + """
(define-fun cap () (_ BitVec 64) (_ bv16777216 64))
(assert (bvule b cap))
(define-fun sum () (_ BitVec 64) (bvadd b c))
"""
check("I5 wrap with unchecked addition", buf, "(and (bvule sum cap) (bvult sum b))", True)
check("I5 accepted chunk", buf, """
    (and (bvule c (bvsub cap b)) (or (bvugt sum cap) (bvult sum b)))""")

# I8. A backend publishes increasing revisions. JSON numbers are exact in this range.
order = variables("Int", "a b c") + """
(assert (and (<= 0 a 9007199254740991) (<= 0 b 9007199254740991)
             (<= 0 c 9007199254740991)))
(define-fun accept ((prev Int) (msg Int)) Int (ite (> prev msg) prev msg))
(define-fun end () Int (accept (accept a b) c))
"""
check("I8 last arrival", order, "(and (> b a) (< c b))", True)
check("I8 latest revision independent of delivery", order, """
    (or (< end a) (< end b) (< end c)
        (distinct end (accept (accept a c) b)))""")

# I9. A pair of distinct original profiles and an arbitrary profile-local layer.
# The injection hypothesis holds for fresh distinct UUIDs. Names may coincide.
binding = variables("Int", "p q newP newQ layer") + """
(assert (and (distinct p q) (distinct newP newQ)))
(define-fun mapped () Int (ite (= layer p) newP newQ))
"""
check("I9 copied ID after reimport", binding, "(and (= layer p) (distinct layer newP))", True)
check("I9 remapping preserves scope", binding, """
    (and (or (= layer p) (= layer q))
         (or (xor (= layer p) (= mapped newP)) (xor (= layer q) (= mapped newQ))))""")

# I10. Returning to A makes endpoint identity alone unsafe. The route counter
# advances on both changes. Assume fewer than 2^64 changes per pending request.
generation = variables("Int", "start via end base") + """
(assert (and (= start end) (distinct start via) (>= base 0)))
(define-fun after () Int (+ base (ite (= start via) 0 1) (ite (= via end) 0 1)))
"""
check("I10 endpoint identity accepts A-B-A", generation, "(= start end)", True)
check("I10 generation rejects A-B-A", generation, "(= after base)")

# I11. Admission uses one consumed plan, a monotonic deadline, the wall
# deadline, a matching route and two independent state/ownership reads.
repair = variables("Bool", "issued confirmed current owner live quiet readback deleted")
repair += variables("Int", "elapsed wallLeft")
repair += """
(define-fun admitted () Bool (and issued confirmed current owner live quiet
                                 (<= 0 elapsed) (< elapsed 60) (> wallLeft 0)))
(define-fun remaining () Bool (and issued (not confirmed)))
(define-fun retry () Bool (and remaining current owner live quiet))
(define-fun success () Bool (and admitted readback deleted))
"""
check("I11 wall clock rollback", repair, "(and (> wallLeft 0) (>= elapsed 60))", True)
check("I11 no expired, unowned or unconfirmed admission", repair, """
(and admitted (or (not current) (not owner) (not live) (not quiet)
                  (>= elapsed 60) (<= wallLeft 0) (not confirmed)))""")
check("I11 success requires readback and retired ledger", repair,
      "(and success (or (not readback) (not deleted)))")
check("I11 no duplicate admission", repair, "(and admitted retry)")

# I12. 0 = accepted, 1 = connection refused, 2 = all other failures.
# A stale client can race with creation of a newer single-use plan.
listener = variables("Int", "probe active request") + """
(assert (and (<= 0 probe 2) (> request 0) (> active 0)))
(define-fun oldQuiet () Bool (not (= probe 0)))
(define-fun newQuiet () Bool (= probe 1))
(define-fun consume ((p Int) (r Int)) Int (ite (= p r) 0 p))
"""
check("I12 timeout was treated as closed", listener, "(and oldQuiet (= probe 2))", True)
check("I12 quiet excludes unknown and listening", listener,
      "(and newQuiet (or (= probe 0) (= probe 2)))")
check("I12 stale request preserves newer token", listener,
      "(and (distinct request active) (distinct (consume active request) active))")
check("I12 consumed token cannot match twice", listener,
      "(and (= active request) (= (consume active request) request))")

# I13. A missing field admits completions with both truth values.
# An independent false conjunct can still determine the result.
unknown = variables("Bool", "other inverted") + """
(define-fun decide ((field Bool)) Bool (xor (and field other) inverted))
(define-fun known () Bool (not other))
"""
check("I13 negating absent process guessed a hit", unknown,
      "(and inverted (decide false) (not (decide true)))", True)
check("I13 a determined conjunction agrees on both completions", unknown,
      "(and known (xor (decide false) (decide true)))")
check("I13 an indeterminate conjunction has opposing completions", unknown,
      "(and (not known) (= (decide false) (decide true)))")

# I14. A preference edit precedes core reload. 'active' here is the union
# of protected names in each required runtime, including inactive rejections.
dns = variables("Bool", "saved active readable running") + """
(define-fun allowed () Bool (and (not saved) (or (not running) (and readable (not active)))))
"""
check("I14 checking preferences alone leaks old scene", dns,
      "(and running active (not saved))", True)
check("I14 no public comparison on protected or unreadable runtime", dns,
      "(and allowed (or saved (and running (or active (not readable)))))")

# I15. One host, two observations from the same sampling interval. A repeated
# connection ID is one witness. The ID is not proof of process identity.
obs = variables("Int", "a b start now t1 t2") + """
(assert (and (> a 0) (> b 0) (<= start now)))
(define-fun old () Bool (and (<= start t1) (<= start t2)))
(define-fun attributed () Bool (and old (<= t1 now) (<= t2 now) (= a b)))
"""
check("I15 host set conflates independent observations", obs,
      "(and old (<= t1 now) (<= t2 now) (distinct a b))", True)
check("I15 duplicate snapshots or reject", obs,
      "(and attributed (or (> t1 now) (> t2 now) (distinct a b)))")

# I16. The live address check has three outcomes. Unknown cannot authorize
# either a manual compatibility write or an implicit bypass in a preset.
address = variables("Bool", "running observed overlap tunBusy") + """
(define-fun conflict () Bool (and observed overlap))
(define-fun legacy () Bool (and running (not conflict)))
(define-fun compatible () Bool (and legacy observed (not tunBusy)))
"""
check("I16 missing interfaces were indistinguishable from no overlap", address,
      "(and legacy (not observed) overlap)", True)
check("I16 compatibility admission requires current address evidence", address,
      "(and compatible (or (not observed) overlap tunBusy))")

# I17. Two different observation times and an arbitrary eligibility threshold.
# Insertion order is unconstrained. Equal timestamps are handled by conflict tests.
history = variables("Int", "ta tb sa sb threshold") + """
(assert (and (distinct ta tb) (<= 0 sa 100) (<= 0 sb 100) (<= 30 threshold 90)))
(define-fun latest ((a Int) (x Int) (b Int) (y Int)) Int (ite (> a b) x y))
"""
check("I17 file tail can hide a recent breach", history,
      "(and (> ta tb) (< sa threshold) (>= sb threshold))", True)
check("I17 newest score invariant under swap", history,
      "(distinct (latest ta sa tb sb) (latest tb sb ta sa))")

# I18. A delayed generic save races a manual pause. Specialized approval has
# a separate path. A restore never imports permission to select a local node.
approval = variables("Bool", "old paused importSettings")
approval += """
(define-fun live () Bool (and old (not paused)))
(define-fun next () Bool (ite importSettings false live))
"""
check("I18 stale form can re-arm", approval, "(and old paused (not live))", True)
check("I18 neither update can grant missing authority", approval,
      "(and next (or importSettings (not live)))")

# I19. Upper bounds immediately after a successful sweep (stable clock,
# ordinary files, no concurrent writer). Both streams plus optional core log.
rotation = variables("Int", "active previous activeHours archiveHours") + """
(assert (and (>= active 0) (>= previous 0) (>= activeHours 0) (>= archiveHours 0)))
(define-fun limit () Int 4194304)
(define-fun roll () Bool (or (>= active limit) (> previous limit)
                           (>= activeHours 72) (>= archiveHours 72)))
(define-fun tail () Int (ite (>= activeHours 96) 0 (ite (> active limit) limit active)))
(define-fun retained () Int (ite roll tail (+ active previous)))
"""
check("I19 per-stream disk budget", rotation, "(> retained (* 2 limit))")
check("I19 no seven-day-old byte in normal archive", rotation, """
    (and (< activeHours 96) (< archiveHours 72) (>= (+ activeHours archiveHours) 168))""")
check("I19 burst between sweeps", rotation + variables("Int", "written"),
      "(and (> written 0) (> (+ retained written) (* 2 limit)))", True)

# I20. The WS batch checks its count and budget after each bounded push.
batch = variables("Int", "count used nextBytes") + """
(assert (and (<= 0 count) (< count 400) (<= 0 used) (< used 131072)
             (<= 0 nextBytes 8192)))
"""
check("I20 batch envelope", batch,
      "(or (> (+ 1 count) 400) (>= (+ used nextBytes) (+ 131072 8192)))")
