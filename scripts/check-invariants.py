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
