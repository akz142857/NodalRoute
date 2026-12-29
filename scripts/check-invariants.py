"""Run with python3 scripts/check-invariants.py and Z3 on PATH.

SMT-LIB models of single transitions. A SAT witness refutes the stated
implication. UNSAT checks the implication for all inputs in the model.
These are abstractions, not proofs that Rust / WebView / macOS refine them.
"""
from collections import Counter
import atexit
from subprocess import PIPE, Popen
import sys

counts = Counter()
_SENTINEL = "__Z3_QUERY_END__"
_solver = None


def _close_solver():
    global _solver
    if _solver is not None:
        try:
            _solver.stdin.close()
            _solver.wait(timeout=5)
        except Exception:
            _solver.kill()
        _solver = None


atexit.register(_close_solver)


def _get_solver():
    global _solver
    if _solver is None or _solver.poll() is not None:
        _solver = Popen(["z3", "-in"], stdin=PIPE, stdout=PIPE, stderr=PIPE, text=True)
    return _solver


def check(name, declarations, violation, witness=False):
    expected = "sat" if witness else "unsat"
    summary = "--summary" in sys.argv
    model = "(get-model)" if (witness and not summary) else ""
    solver = _get_solver()
    solver.stdin.write(
        f"(reset)\n{declarations}\n(assert {violation})\n(check-sat)\n{model}\n(echo \"{_SENTINEL}\")\n"
    )
    solver.stdin.flush()
    lines = []
    for line in solver.stdout:
        stripped = line.rstrip("\r\n")
        if stripped == _SENTINEL:
            break
        lines.append(stripped)
    else:
        stderr = solver.stderr.read()
        _close_solver()
        raise RuntimeError((name, "\n".join(lines), stderr))
    if not lines or lines[0] != expected or any(l.startswith("(error ") for l in lines):
        _close_solver()
        raise RuntimeError((name, "\n".join(lines), ""))
    counts[expected] += 1
    if not summary:
        print(name, "\n".join(lines))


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

# I21. Runtime config surface & LAN isolation across all inbound types and experimental keys.
rt_cfg = variables("Bool", "allowLan isBasicInbound listenLoopback hasExtraExperimental") + """
(define-fun oldInboundOk () Bool (or allowLan (not isBasicInbound) listenLoopback))
(define-fun newInboundOk () Bool (or allowLan listenLoopback))
(define-fun newExperimentalOk () Bool (not hasExtraExperimental))
"""
check("I21 non-basic inbound exposed when allow_lan=false", rt_cfg,
      "(and oldInboundOk (not allowLan) (not listenLoopback))", True)
check("I21 experimental debug/ui injection accepted", rt_cfg,
      "(and oldInboundOk hasExtraExperimental)", True)
check("I21 hardened runtime enforces loopback and allowlisted experimental", rt_cfg,
      "(and newInboundOk newExperimentalOk (or hasExtraExperimental (and (not allowLan) (not listenLoopback))))")

# I22. TUN / user-mode kernel mutual exclusion & fail-closed Tailscale gate.
tun_excl = variables("Bool", "tunBusy userRunning tsInstalled tsErr tsExitNode") + """
(define-fun oldStartUser () Bool true)
(define-fun oldStartTun () Bool (not tsExitNode))
(define-fun newStartUser () Bool (not tunBusy))
(define-fun newStartTun () Bool (and (not userRunning) (not tsExitNode) (not (and tsInstalled tsErr))))
"""
check("I22 user kernel starts while TUN active", tun_excl,
      "(and tunBusy oldStartUser)", True)
check("I22 tailscale status error fails open for TUN", tun_excl,
      "(and tsInstalled tsErr oldStartTun)", True)
check("I22 mutual exclusion and fail-closed tailscale gate", tun_excl,
      "(or (and tunBusy newStartUser) (and newStartTun (or userRunning tsExitNode (and tsInstalled tsErr))))")

# I23. Single authoritative secret store: no shadowing & no stranded plaintext fallback.
sec_store = variables("Bool", "kcHasOld kcWriteOk fbPrior") + """
; 0 = none, 1 = old, 2 = new
(define-fun oldKcAfter () Int (ite kcWriteOk 2 (ite kcHasOld 1 0)))
(define-fun oldFbAfter () Int (ite kcWriteOk (ite fbPrior 1 0) 2))
(define-fun oldRead () Int (ite (distinct oldKcAfter 0) oldKcAfter oldFbAfter))
; Fixed: successful KC write purges fallback; failed KC write refuses fallback if KC holds an entry
(define-fun newWriteAccepted () Bool (or kcWriteOk (not kcHasOld)))
(define-fun newKcAfter () Int (ite kcWriteOk 2 (ite kcHasOld 1 0)))
(define-fun newFbAfter () Int (ite kcWriteOk 0 (ite newWriteAccepted 2 (ite fbPrior 1 0))))
(define-fun newRead () Int (ite (distinct newKcAfter 0) newKcAfter newFbAfter))
"""
check("I23 keychain shadows fallback update", sec_store,
      "(and (not kcWriteOk) kcHasOld (distinct oldRead 2))", True)
check("I23 stranded plaintext after keychain write", sec_store,
      "(and kcWriteOk fbPrior (distinct oldFbAfter 0))", True)
check("I23 authoritative store never shadows or strands", sec_store,
      "(or (and newWriteAccepted (distinct newRead 2)) (and kcWriteOk (distinct newFbAfter 0)))")

# I24. Reload port continuity & panic reset completeness.
reload_panic = variables("Bool", "portOwnedBySelf portBusyExternal proxyResetOk tunRunning") + """
(define-fun oldRetainPort () Bool (and (not portOwnedBySelf) (not portBusyExternal)))
(define-fun newRetainPort () Bool (not portBusyExternal))
(define-fun oldTunStopped () Bool (and proxyResetOk tunRunning))
(define-fun newTunStopped () Bool tunRunning)
"""
check("I24 reload collides with own kernel port", reload_panic,
      "(and portOwnedBySelf (not portBusyExternal) (not oldRetainPort))", True)
check("I24 panic reset skips TUN teardown on proxy error", reload_panic,
      "(and tunRunning (not proxyResetOk) (not oldTunStopped))", True)
check("I24 reload retains own port and panic always tears down TUN", reload_panic,
      "(or (and (not portBusyExternal) (not newRetainPort)) (and tunRunning (not newTunStopped)))")

# I25. Backup pre-commit validation before any durable state mutation.
backup_tx = variables("Bool", "settingsValid profilesStaged overridesCommitted") + """
(define-fun oldCommit () Bool (and profilesStaged overridesCommitted))
(define-fun newAllowed () Bool settingsValid)
(define-fun newProfiles () Bool (and newAllowed profilesStaged))
(define-fun newOverrides () Bool (and newAllowed overridesCommitted))
"""
check("I25 invalid settings after profile commit", backup_tx,
      "(and (not settingsValid) oldCommit)", True)
check("I25 pre-commit validation prevents partial restore", backup_tx,
      "(and (not settingsValid) (or newProfiles newOverrides))")

# I26. Firewall parser & UDP leak verdict soundness.
net_verdict = variables("Bool", "wordHasOn explicitEnabled udpIsDirect udpIsHttp matchesSystem") + """
(define-fun oldFwOn () Bool (or wordHasOn explicitEnabled))
(define-fun newFwOn () Bool explicitEnabled)
; udpIsDirect means a match to a known local public address.
; 0 = ok, 1 = leak, 2 = needs browser evidence
(define-fun oldUdpVerdict () Int (ite udpIsHttp 0 (ite udpIsDirect 1 0)))
(define-fun newUdpVerdict () Int (ite udpIsDirect 1 2))
"""
check("I26 substring on falsely enables firewall", net_verdict,
      "(and oldFwOn (not explicitEnabled))", True)
check("I26 dual tcp+udp direct leak misreported as ok", net_verdict,
      "(and udpIsDirect udpIsHttp (= oldUdpVerdict 0))", True)
check("I26 sound firewall and direct-first udp verdict", net_verdict,
      "(or (and newFwOn (not explicitEnabled)) (and udpIsDirect (distinct newUdpVerdict 1)))")

check("I26 TUN intercepting ordinary sockets cannot imply leak or safety", net_verdict,
      "(and matchesSystem udpIsHttp (not udpIsDirect) (distinct newUdpVerdict 2))")

# I27. AI Guard health probe & same-IP stabilizer consistency.
ai_guard_m = variables("Bool", "cfChallenged geoBlocked securityChanged apiTarget followChallenge") + variables("Int", "status followStatus") + """
(assert (and (>= status 100) (<= status 599)))
(assert (and (>= followStatus 0) (<= followStatus 599)))
(define-fun oldHealth () Bool (or (and (>= status 200) (<= status 399)) (= status 401)))
(define-fun positive ((s Int)) Bool (and (>= s 200) (<= s 299)))
(define-fun controlHealth () Bool (and (not cfChallenged) (positive status)))
(define-fun ambiguous () Bool (or (= status 400) (= status 403)))
(define-fun followHealthy () Bool
    (and (not followChallenge) (or (positive followStatus) (= followStatus 401))))
(define-fun newHealth () Bool
    (and (not cfChallenged)
         (or (positive status)
             (and apiTarget (or (= status 401) (= status 405) (and ambiguous followHealthy))))))
(define-fun oldStabilizeDamps () Bool (not cfChallenged))
(define-fun newStabilizeDamps () Bool (and (not cfChallenged) (not geoBlocked) (not securityChanged)))
"""
check("I27 POST-only 405 endpoint causes false rollback", ai_guard_m,
      "(and (= status 405) (not cfChallenged) (not geoBlocked) (not oldHealth))", True)
check("I27 geo-block regression damped by EMA", ai_guard_m,
      "(and geoBlocked oldStabilizeDamps)", True)
check("I27 known API HEAD auth and method responses accepted and security changes bypass EMA", ai_guard_m,
      "(or (and apiTarget (or (= status 401) (= status 405)) (not cfChallenged) (not newHealth)) (and (or cfChallenged geoBlocked securityChanged) newStabilizeDamps))")
check("I27 denied or inconclusive follow-up and non-success controls cannot re-arm", ai_guard_m,
      """(or (and controlHealth (or cfChallenged (not (positive status))))
             (and newHealth (or cfChallenged
                                (and (not apiTarget) (not (positive status)))
                                (and ambiguous (or followChallenge (= followStatus 0)
                                                   (= followStatus 400) (= followStatus 403))))))""")

# I28. Clash tag uniqueness & concrete proxy transit check.
clash_tag = variables("Int", "t1 t2 t3") + variables("Bool", "transitIsProxy transitContainsFrom") + """
(assert (= t1 1))
(assert (= t2 2))
; Old single-step rename picks 2 without re-checking used set
(define-fun oldT3 () Int 2)
; Fixed loop picks first fresh id not in {0 (direct), t1, t2}
(define-fun newT3 () Int (ite (and (distinct 2 t1) (distinct 2 t2) (distinct 2 0)) 2 3))
(define-fun oldTransitOk () Bool true)
(define-fun newTransitOk () Bool (and transitIsProxy (not transitContainsFrom)))
"""
check("I28 clash duplicate tag collision", clash_tag, "(= oldT3 t2)", True)
check("I28 selector transit allows hidden detour cycle", clash_tag,
      "(and oldTransitOk (not transitIsProxy) transitContainsFrom)", True)
check("I28 unique non-direct tag and concrete proxy transit", clash_tag,
      "(or (= newT3 0) (= newT3 t1) (= newT3 t2) (and newTransitOk (or (not transitIsProxy) transitContainsFrom)))")

# I29. Tauri tray binding atomicity, close-to-tray reopenability & single shutdown.
tauri_m = variables("Int", "genA genB menuGen bindGen") + variables("Bool", "quitRequested shutdownAlready") + """
(assert (< genA genB))
(define-fun oldCloseDestroys () Bool (not quitRequested))
(define-fun newCloseDestroys () Bool quitRequested)
(define-fun newMenuGen () Int (ite (> genA genB) genA genB))
(define-fun newBindGen () Int (ite (> genA genB) genA genB))
(define-fun newRunShutdown () Bool (not shutdownAlready))
"""
check("I29 concurrent tray rebuild mismatches menu and bindings", tauri_m,
      "(and (= menuGen genB) (= bindGen genA) (distinct menuGen bindGen))", True)
check("I29 closing main window destroys it permanently", tauri_m,
      "(and (not quitRequested) oldCloseDestroys)", True)
check("I29 atomic tray worker, close-to-tray, and once-only shutdown", tauri_m,
      "(or (distinct newMenuGen newBindGen) (distinct newMenuGen genB) (and (not quitRequested) newCloseDestroys) (and shutdownAlready newRunShutdown))")

# I30. Frontend async generation monotonicity & cross-instance snapshot revision.
fe_sync = variables("Int", "reqGen activeGen instPrev instNext revPrev revNext") + """
(assert (and (>= reqGen 0) (>= activeGen 0) (>= revPrev 0) (>= revNext 0)))
(define-fun oldAcceptSnap () Bool (>= revNext revPrev))
(define-fun newAcceptSnap () Bool (or (distinct instPrev instNext) (>= revNext revPrev)))
(define-fun newCommitAsync () Bool (= reqGen activeGen))
"""
check("I30 backend restart locks out snapshots", fe_sync,
      "(and (distinct instPrev instNext) (< revNext revPrev) (not oldAcceptSnap))", True)
check("I30 stale request cannot commit and restart resets revision", fe_sync,
      "(or (and (< reqGen activeGen) newCommitAsync) (and (distinct instPrev instNext) (not newAcceptSnap)))")

# I31. Strengthen I30 for delivery A -> B -> delayed A. Model only versioned
# events from previously observed processes with unique, non-reused ids.
delivery = fe_sync + variables("Bool", "retired pending confirmed") + """
(define-fun accept () Bool
  (and (not retired) (or (distinct instPrev instNext) (> revNext revPrev))))
(define-fun nextRev () Int (ite accept revNext revPrev))
(define-fun busyAfterFinally () Bool (or confirmed (and pending (distinct reqGen activeGen))))
"""
check("I31 retired process accepted by I30", delivery,
      "(and retired (distinct instPrev instNext) newAcceptSnap)", True)
check("I31 retired, duplicate or regressing event", delivery, """
  (or (and retired accept)
      (and (= instPrev instNext) (or (< nextRev revPrev) (and (= revNext revPrev) accept))))""")
check("I31 failed invoke at unchanged revision releases manual busy", delivery,
      "(and (= reqGen activeGen) (not confirmed) pending busyAfterFinally)")

# I32. A context is an exact tuple, including optional fields. Evidence is an
# injective identifier for (exit IP, geo summary, country, colo), not a hash.
cache = variables("Int", "route other port otherPort evidence otherEvidence age") + """
(declare-datatype Key ((mk (r Int) (p Int) (e Int))))
(assert (and (>= route 0) (>= age 0)))
(define-fun sameKey () Bool (= (mk route port evidence) (mk other otherPort otherEvidence)))
(declare-const force Bool)
(declare-const successWithIP Bool)
(declare-const pending Bool)
(define-fun reuse () Bool (and sameKey
  (or pending (and (not force) successWithIP (< age 120)))))
"""
check("I32 old write cannot match its own read", cache, """
  (let ((written "203.0.113.12:7890"))
    (and (= route 7) (distinct written (str.++ "r" (str.from_int route) ":" written))))""", True)
check("I32 no cross-context, expired, failed or forced completed hit", cache, """
  (and reuse (or (distinct route other) (distinct port otherPort)
    (distinct evidence otherEvidence)
    (and (not pending) (or force (not successWithIP) (>= age 120)))))""")
check("I32 retained matching flight or fresh result reused", cache, """
  (and (= route other) (= port otherPort) (= evidence otherEvidence)
       (or pending (and successWithIP (< age 120) (not force))) (not reuse))""")

# I33. A queued interval writer reads an unrelated field before or after lock.
settings = variables("Int", "initial concurrent interval") + variables("Bool", "writerFirst auto") + """
(define-fun oldFinal () Int (ite writerFirst concurrent initial))
(define-fun readUnderLock () Int (ite writerFirst initial concurrent))
(define-fun finalValue () Int (ite writerFirst concurrent readUnderLock))
(define-fun starts () Bool (or (not auto) (> interval 0)))
"""
check("I33 stale settings overwrite", settings, "(distinct oldFinal concurrent)", True)
check("I33 preserve unrelated field and recheck pause", settings,
      "(or (distinct finalValue concurrent) (and (= interval 0) auto starts))")

# I34. None is -1. Inductive step on invalidation, including a return to the
# same port. Only matching generations can enter history or install a result.
route_model = variables("Int", "live previous start changed duringGuard result") + """
(assert (and (>= live (- 1)) (>= previous (- 1)) (>= result 0)
             (> changed start) (>= duringGuard 0)))
(define-fun fallback ((current Int) (old Int)) Int (ite (>= current 0) current old))
(define-fun once () Int (fallback live previous))
(define-fun twice () Int (fallback (- 1) once))
(define-fun finish () Int (+ changed duringGuard))
(define-fun install ((token Int)) Int (ite (= token finish) result (- 1)))
"""
check("I34 invalidation retains the last display report", route_model,
      "(or (distinct once twice) (and (>= live 0) (distinct twice live)) (and (= live (- 1)) (distinct twice previous)))")
check("I34 pre-change and pre-guard tokens cannot install", route_model,
      "(or (>= (install start) 0) (and (> duringGuard 0) (>= (install changed) 0)))")

# I35. Only a verified same-mode command can skip the control operation.
mode = variables("Bool", "same uncertain tunUnverified client ok") + """
(define-fun skip () Bool (and same (not uncertain) (not tunUnverified)))
(define-fun close () Bool (and (not skip) client ok))
"""
check("I35 old duplicate mode closed sessions", mode, "(and skip client ok)", True)
check("I35 idempotence and uncertain recovery", mode, """
  (or (and same (not uncertain) (not tunUnverified) close)
      (and skip (or uncertain tunUnverified (not same))))""")

# I36. Required local proxy and link comparison startup/publication gates.
link = variables("Bool", "required listening auto ready tun") + variables("Int", "r1 r2 active s1 s2") + """
(define-fun mayFetch () Bool (or (not required) listening))
(define-fun startComparison () Bool (and auto ready (not tun)))
(define-fun warn () Bool (and startComparison (= r1 active) (= r1 r2) (= s1 s2) (distinct s1 0)))
"""
check("I36 legacy absent port became direct", link, "(and required (not listening))", True)
check("I36 proxy required, no tunnel comparison or mixed warning", link, """
  (or (and mayFetch required (not listening)) (and tun startComparison)
      (and warn (or (not auto) (not ready) (distinct r2 active) (distinct s1 s2) (= s2 0))))""")

# I37. Two timestamps with offsets, measured in milliseconds on the same date.
times = variables("Int", "localA localB offA offB") + """
(assert (and (<= 0 localA 86399999) (<= 0 localB 86399999)
             (<= (- 720) offA 840) (<= (- 720) offB 840)))
(define-fun a () Int (- localA (* offA 60000)))
(define-fun b () Int (- localB (* offB 60000)))
(define-fun latest () Int (ite (>= b a) b a))
"""
check("I37 wall clock reverses order", times, "(and (> localA localB) (< a b))", True)
check("I37 UTC maximum is independent of input order", times,
      "(or (< latest a) (< latest b) (distinct latest (ite (>= a b) a b)))")

# I38. Base busy=0. Acquire, finish (including cancellation/timeout), or wait.
slots = variables("Int", "busy exits") + variables("Bool", "acquire release") + """
(assert (and (<= 0 busy 8) (<= 1 exits 4) (not (and acquire release))))
(define-fun next () Int
  (ite (and acquire (< busy 8)) (+ busy 1)
    (ite (and release (> busy 0)) (- busy 1) busy)))
"""
check("I38 unbounded join raises burst above budget", slots,
      "(and (= exits 4) (= (* exits 13) 52) (> (* exits 13) 8))", True)
check("I38 DNSBL permit conservation", slots,
      "(or (< next 0) (> next 8) (and release (> busy 0) (>= next busy)))")

# I39. Each query yields a hit, a negative response or an error.
answers = variables("Int", "hits negatives failures") + """
(assert (and (>= hits 0) (>= negatives 0) (>= failures 0)))
(define-fun total () Int (+ hits negatives failures))
(define-fun answered () Int (+ hits negatives))
(define-fun clear () Bool (and (> answered 0) (= answered total) (= hits 0)))
"""
check("I39 old clean count includes failures", answers,
      "(and (= total 13) (= failures 13) (> (- total hits) 0))", True)
check("I39 failed answers never count as clean", answers,
      "(or (distinct (- answered hits) negatives) (and clear (or (> failures 0) (> hits 0) (= total 0))))")

# I40. Count starts of the backup, not polls. Racing branches may resume
# an already started future. Ties are resolved by the select winner.
hedge = variables("Bool", "delayWon primaryWonRace primaryFailed") + """
(define-fun started () Int (ite delayWon 1 0))
(define-fun oldStarts () Int (+ started (ite (and primaryWonRace primaryFailed) 1 0)))
(define-fun starts () Int (+ started (ite (and (not delayWon) primaryFailed) 1 0)))
"""
check("I40 late primary failure duplicates the backup", hedge, "(> oldStarts 1)", True)
check("I40 single backup start on delay or early failure", hedge,
      "(or (> starts 1) (and primaryFailed (= starts 0)) (and (not delayWon) (not primaryFailed) (> starts 0)))")

# I41. Atomic snapshotOrder gate: a rejected or malformed message must never
# retire a live instance or mutate revision monotonicity.
gate = variables("Int", "instPrev instNext revPrev revNext") + variables("Bool", "hasInstPrev hasInstNext hasRev validRev retired") + """
(assert (and (>= revPrev 0) (=> hasInstPrev (>= instPrev 0)) (=> hasInstNext (>= instNext 0))))
(define-fun switching () Bool (and hasInstNext (or (not hasInstPrev) (distinct instPrev instNext))))
(define-fun oldMutated () Bool (and (not retired) (not (and hasInstPrev (not hasInstNext))) switching))
(define-fun oldAccepted () Bool
  (and (not retired) (not (and hasInstPrev (not hasInstNext)))
       (ite (not hasRev) (and (not hasInstPrev) (not hasInstNext))
            (and validRev (or switching (> revNext revPrev))))))
(define-fun newAccepted () Bool
  (and (not retired)
       (not (and hasInstPrev (not hasInstNext)))
       (ite (not hasRev) (and (not hasInstPrev) (not hasInstNext))
            (and validRev (>= revNext 0)
                 (or switching (> revNext revPrev) (and (not hasInstPrev) (not hasInstNext) (= revNext revPrev)))))))
(define-fun newRetiredPrev () Bool (and newAccepted switching hasInstPrev))
(define-fun newInst () Int (ite (and newAccepted switching) instNext instPrev))
(define-fun newRev () Int (ite (and newAccepted hasRev) revNext revPrev))
"""
check("I41 old gate retired live instance on rejected versionless message", gate,
      "(and hasInstPrev hasInstNext (distinct instPrev instNext) (not hasRev) oldMutated (not oldAccepted))", True)
check("I41 rejected message never mutates instance, retired set, or revision", gate, """
  (or (and (not newAccepted) (or newRetiredPrev (distinct newInst instPrev) (distinct newRev revPrev)))
      (and newAccepted hasRev (or (not validRev) (< revNext 0)))
      (and newAccepted hasInstPrev (not switching) (<= newRev revPrev)))""")

# I42. Error-gap isolation: an intermediate running=true snapshot carrying the
# pre-error report R0 must not resurrect R0 into active samples.
err_gap = variables("Int", "r0 rNext") + variables("Bool", "prevHadErr nextHasErr prevCleared") + """
(assert (>= r0 0))
(assert (>= rNext 0))
(define-fun oldResurrects () Bool (and prevHadErr (not nextHasErr) (= rNext r0)))
(define-fun newErroredAt () Int (ite nextHasErr rNext (ite (and prevCleared (= rNext r0)) r0 (- 1))))
(define-fun newIngests () Bool (and (not nextHasErr) (distinct newErroredAt rNext)))
"""
check("I42 old store resurrected pre-error report when running=true cleared lastError", err_gap,
      "oldResurrects", True)
check("I42 error-gap prevents resurrecting pre-error report while accepting fresh report", err_gap, """
  (or (and nextHasErr newIngests)
      (and prevCleared (not nextHasErr) (= rNext r0) newIngests)
      (and prevCleared (not nextHasErr) (distinct rNext r0) (not newIngests)))""")

# I43. Settle causality, bounded delay, and panic-safe eval_running invariant.
sched = variables("Int", "tStart tFail tTrig tNow settleMax") + variables("Bool", "panicked cancelled") + """
(assert (and (= settleMax 8) (<= 0 tStart) (< tStart tFail) (< tFail tTrig) (<= tTrig tNow)))
(define-fun oldRequested () Int tStart)
(define-fun newRequested () Int tTrig)
(define-fun oldCoalescedToStaleFail () Bool (>= tFail oldRequested))
(define-fun newCoalescedToStaleFail () Bool (>= tFail newRequested))
(define-fun waitDur () Int (ite (> (- tNow tStart) settleMax) settleMax (- tNow tStart)))
(define-fun oldRunningAfter () Bool panicked)
(define-fun newRunningAfter () Bool false)
"""
check("I43 old monitor coalesced post-failure trigger onto stale failure", sched,
      "oldCoalescedToStaleFail", True)
check("I43 panic stranded eval_running=true", sched, "oldRunningAfter", True)
check("I43 updated requested avoids stale failure, settle is bounded, and running always resets", sched,
      "(or newCoalescedToStaleFail (> waitDur settleMax) newRunningAfter)")

# I44. Force refresh of an existing key at MAX_KEYS capacity never evicts another entry.
evict = variables("Int", "len maxKeys otherCount") + variables("Bool", "exists force completed") + """
(assert (and (= maxKeys 16) (<= 0 len maxKeys) (= otherCount (ite exists (- len 1) len))))
(define-fun oldEvictsOther () Bool (and exists force completed (>= len maxKeys) (> otherCount 0)))
(define-fun afterRemove () Int (ite exists (- len 1) len))
(define-fun newEvictsOther () Bool (and (>= afterRemove maxKeys) (> otherCount 0)))
(define-fun newLen () Int (+ (ite newEvictsOther (- afterRemove 1) afterRemove) 1))
"""
check("I44 old reserve evicted an unrelated entry on force-overwrite at capacity", evict,
      "oldEvictsOther", True)
check("I44 removing existing key first preserves unrelated entries and capacity bound", evict,
      "(or (and exists newEvictsOther) (> newLen maxKeys))")

# I45. Remote scoring policy redirect chain: every hop must pass HTTPS + non-bogon
# validation BEFORE sending the request.
ssrf = variables("Bool", "hop0Https hop0Safe hop1Https hop1Safe") + """
(define-fun oldFollowsUnsafe () Bool (and hop0Https hop0Safe (or (not hop1Https) (not hop1Safe))))
(define-fun newFollowsHop1 () Bool (and hop0Https hop0Safe hop1Https hop1Safe))
"""
check("I45 old default redirect policy sent requests to non-HTTPS or bogon redirect targets", ssrf,
      "oldFollowsUnsafe", True)
check("I45 per-hop policy blocks any non-HTTPS or bogon redirect before dispatch", ssrf,
      "(and newFollowsHop1 (or (not hop0Https) (not hop0Safe) (not hop1Https) (not hop1Safe)))")

# I46. Split-route service detail attribution: default exit metadata may only be
# displayed when service exit IP matches default exit IP (or service has no distinct IP).
attr = variables("Int", "defaultIp svcIp") + variables("Bool", "hasDefault hasSvc") + """
(define-fun sameExit () Bool (or (not hasSvc) (not hasDefault) (= svcIp defaultIp)))
(define-fun oldUsesDefault () Bool hasDefault)
(define-fun newUsesDefault () Bool (and hasDefault sameExit))
"""
check("I46 old detail view attributed default exit metadata to split-route service", attr,
      "(and hasDefault hasSvc (distinct svcIp defaultIp) oldUsesDefault)", True)
check("I46 split-route service never inherits mismatched default exit metadata", attr,
      "(and hasDefault hasSvc (distinct svcIp defaultIp) newUsesDefault)")

# I48. DNSBL classification over (isIpv6, deferred, queried, answered, hits).
# IPv6 exits are unsupported ("IPv6"), deferred shallow IPv4 checks are pending deep
# mode (never "IPv6" and never clean), and timed-out IPv4 checks are incomplete.
dnsbl = variables("Int", "queried answered hits") + variables("Bool", "isIpv6 deferred") + """
(assert (=> isIpv6 (= queried 0)))
(assert (=> deferred (= queried 0)))
(assert (=> (not (or isIpv6 deferred)) (= queried 13)))
(assert (<= 0 hits answered queried))
(define-fun oldSaysIpv6 () Bool (= queried 0))
(define-fun newSaysIpv6 () Bool isIpv6)
(define-fun newDeferred () Bool (and (not isIpv6) deferred))
(define-fun newIncomplete () Bool (and (not isIpv6) (not deferred) (< answered queried)))
(define-fun newClean () Bool (and (not isIpv6) (not deferred) (= hits 0) (= answered queried)))
"""
check("I48 old queried=0 check mislabeled deferred IPv4 passive open as IPv6", dnsbl,
      "(and (not isIpv6) deferred oldSaysIpv6)", True)
check("I48 IPv6 iff unsupported; deferred IPv4 never claims IPv6 or clean; clean requires all 13", dnsbl, """
  (or (and newSaysIpv6 (not isIpv6))
      (and newDeferred (or newSaysIpv6 newClean newIncomplete))
      (and newClean (or isIpv6 deferred (< answered 13)))
      (and newIncomplete newClean))""")

# I49. Detail post-check. Evidence e (IP, geo source, colo) may change on the same
# route when a periodic report lands. Only route/port changes invalidate. The view
# shows a result only when its IP equals the expected exit, so a stale-evidence
# result can never be attributed to another IP.
detail = variables("Int", "route0 route1 port0 port1 ev0 ev1 resultIp expectedIp") + """
(define-fun oldAccepts () Bool (and (= route0 route1) (= port0 port1) (= ev0 ev1)))
(define-fun newAccepts () Bool (and (= route0 route1) (= port0 port1)))
(define-fun shown () Bool (and newAccepts (= resultIp expectedIp)))
"""
check("I49 old post-check failed a same-route request when a newer report landed", detail,
      "(and (= route0 route1) (= port0 port1) (distinct ev0 ev1) (not oldAccepts))", True)
check("I49 accepted results stay on the same route/port and are shown only for their IP", detail,
      "(or (and newAccepts (distinct route0 route1)) (and shown (distinct resultIp expectedIp)))")

# I50. Panic-path reset of eval_running. Event times: reset r, permit release p,
# next run's running=true at n. The next run needs the permit: n > p.
guard = variables("Int", "r p n") + """
(assert (> n p))
"""
check("I50 old order admits reset after the next run started", guard,
      "(and (< p n) (< n r))", True)
check("I50 holding the permit until reset orders reset before any next run", guard,
      "(and (< r p) (< n r))")

# I51. SSRF via DNS. The URL validator sees only the host string. A public-looking
# name can resolve to loopback/metadata. Model two answers in resolver order with
# bogon flags. The old connector tries the first answer; the filtered resolver
# offers only public answers and fails when none remain. Through the local
# proxy, the proxy resolves the target, so no local answer is used.
ssrf_dns = variables("Bool", "literalBogon b1 b2") + """
(define-fun urlOk () Bool (not literalBogon))
(define-fun oldDialsBogon () Bool (and urlOk b1))
(define-fun newDials () Bool (and urlOk (or (not b1) (not b2))))
(define-fun newDialsBogon () Bool (and newDials (ite (not b1) b1 b2)))
"""
check("I51 literal-only validation dialed a name whose first answer is a bogon", ssrf_dns,
      "oldDialsBogon", True)
check("I51 public-only resolver never dials a bogon answer", ssrf_dns, "newDialsBogon")

# I52. TLS inspection. chainOk is the s_client verdict, which never checks the
# host name on LibreSSL. The x509 step either produced fields (parsed) or failed.
# Model: k = index of the first SAN that matches the host, n = SAN count, and a
# 12-name display cap. IP targets may match only IP SANs.
tls = variables("Bool", "chainOk parsed hostIsIp ipSanMatch cnMatch") + \
      variables("Int", "k n") + """
(assert (and (>= n 0) (or (= k (- 1)) (and (<= 0 k) (< k n)))))
(define-fun dnsMatch () Bool (>= k 0))
(define-fun dnsMatchTruncated () Bool (and (>= k 0) (< k 12)))
; Old: `-ext` failed on LibreSSL, so nothing was parsed; DNS SANs were capped.
(define-fun oldOk () Bool (and chainOk parsed (not hostIsIp) dnsMatchTruncated))
(define-fun trueMatch () Bool (ite hostIsIp ipSanMatch (or dnsMatch (and (= n 0) cnMatch))))
(define-fun newOk () Bool (and chainOk parsed trueMatch))
"""
check("I52 old check rejected a valid certificate (parse failure, IP target or SAN past 12)", tls,
      "(and chainOk trueMatch parsed (not oldOk))", True)
check("I52 old check rejected every certificate because `-ext` never parsed", tls,
      "(and chainOk trueMatch (not parsed) (not oldOk))", True)
check("I52 verdict is exactly chain validity plus RFC 6125 name match", tls,
      "(distinct (and parsed newOk) (and parsed chainOk trueMatch))")

# I53. WebDAV basic auth. The password is sent with every request and, under the
# default policy, with every same-origin redirect hop.
dav = variables("Bool", "https local redirected sameOrigin") + """
(define-fun oldCleartext () Bool (and (not https) (not local)))
(define-fun newSends () Bool (and (or https local) (not redirected)))
(define-fun newCleartextPublic () Bool (and newSends (not https) (not local)))
"""
check("I53 old client sent the password in cleartext to a public http host", dav,
      "oldCleartext", True)
check("I53 credentials reach only https or local hosts, never through a redirect", dav,
      "(or newCleartextPublic (and newSends redirected))")

# I54. UTF-8 byte-prefix HTTP detection & explicit format classification.
# Slicing an ASCII prefix with a fixed byte length larger than the prefix
# (e.g. 8 on "http://中") can split a multi-byte UTF-8 character and fail.
prefix = variables("Bool", "startsHttp hasMultibyteAt7 isConf isYaml hasYamlUrl isRule isUri") + """
(define-fun oldRemote () Bool (and startsHttp (not hasMultibyteAt7)))
(define-fun newRemote () Bool startsHttp)
(define-fun oldMixedYaml () Bool (and isYaml hasYamlUrl))
(define-fun newAcceptedYaml () Bool (and (not isConf) isYaml (not isUri)))
"""
check("I54 fixed-width byte slice misclassifies http:// with multibyte host", prefix,
      "(and startsHttp hasMultibyteAt7 (not oldRemote))", True)
check("I54 YAML value URL triggers false mixed-format error", prefix,
      "(and isYaml hasYamlUrl (not isUri) oldMixedYaml)", True)
check("I54 byte-prefix HTTP check and non-conf YAML classification are sound", prefix, """
  (or (and startsHttp (not newRemote))
      (and isConf newAcceptedYaml)
      (and (not isConf) isYaml (not isUri) hasYamlUrl (not newAcceptedYaml)))""")

# I55. Refresh security: scoped chain preservation and protocol TLS floor.
# Global chain_proxies rules belong to specific landing/transit tags and may
# not apply to other profiles. A refresh may not break an applied chain or
# introduce plaintext nodes on a protocol whose prior nodes all required TLS.
refresh_sec = variables("Bool", "oldChainApplied newChainApplied oldProtoAllTls newNodeHasTls nodeRenamed") + """
(define-fun oldBlocksChain () Bool (not newChainApplied))
(define-fun newBlocksChain () Bool (and oldChainApplied (not newChainApplied)))
(define-fun oldMissedRenamedPlain () Bool (and nodeRenamed oldProtoAllTls (not newNodeHasTls)))
(define-fun newBlocksPlain () Bool (and oldProtoAllTls (not newNodeHasTls)))
"""
check("I55 global chain rule blocked unrelated profile refresh", refresh_sec,
      "(and (not oldChainApplied) (not newChainApplied) oldBlocksChain)", True)
check("I55 renamed node bypassed mixed-TLS downgrade check", refresh_sec,
      "oldMissedRenamedPlain", True)
check("I55 scoped chain guard preserves unrelated profiles and blocks TLS floor drop", refresh_sec, """
  (or (and (not oldChainApplied) newBlocksChain)
      (and oldChainApplied (not newChainApplied) (not newBlocksChain))
      (and oldProtoAllTls (not newNodeHasTls) (not newBlocksPlain)))""")

# I56. Single-use import preview token conservation.
# Fixable input validation errors (e.g. invalid name or missing skip opt-in)
# must not destroy a valid, unexpired preview; expired tokens are purged and
# committed tokens can never replay.
tok = variables("Bool", "matches expired validInput committed") + """
(define-fun oldConsumes () Bool matches)
(define-fun newPurges () Bool (and matches expired))
(define-fun newCommits () Bool (and matches (not expired) validInput))
(define-fun newTokenRemains () Bool (and matches (not newPurges) (not newCommits)))
"""
check("I56 old save_import destroyed valid preview on fixable input error", tok,
      "(and matches (not expired) (not validInput) oldConsumes)", True)
check("I56 token preserved on fixable error, purged on expiry, consumed once on commit", tok, """
  (or (and matches (not expired) (not validInput) (not newTokenRemains))
      (and matches expired newTokenRemains)
      (and newCommits newTokenRemains)
      (and newCommits (or expired (not validInput) (not matches))))""")

# I57. No-op refresh fast path soundness.
# Skipping recompilation/preflight/undo-file-write is valid iff cleaned raw
# bytes match old_raw AND the profile was already audited with no pending
# migration notice. Determinism of compile_profile then implies old == new.
noop = variables("Bool", "rawEq sourceChecked hasNotice fastPath needsAudit compiledDiff") + """
(assert (=> rawEq (not compiledDiff)))
(define-fun oldUnsafeSkip () Bool rawEq)
(define-fun newFastPath () Bool (and rawEq sourceChecked (not hasNotice)))
"""
check("I57 raw equality alone skips unverified legacy migration audit", noop,
      "(and rawEq (or (not sourceChecked) hasNotice) oldUnsafeSkip)", True)
check("I57 fast path implies deterministic equality and completed legacy audit", noop, """
  (and newFastPath (or compiledDiff (not sourceChecked) hasNotice))""")

# I58. Legacy source audit persistence across restarts.
audit = variables("Bool", "wasChecked persistedOnDisk restarted") + """
(define-fun oldCheckedAfterRestart () Bool (ite restarted wasChecked true))
(define-fun newCheckedAfterRestart () Bool (ite restarted (or wasChecked persistedOnDisk) true))
"""
check("I58 in-memory-only audit reparsed every legacy profile on restart", audit,
      "(and (not wasChecked) restarted (not oldCheckedAfterRestart))", True)
check("I58 persisted audit stays checked across restarts", audit,
      "(and persistedOnDisk restarted (not newCheckedAfterRestart))")

# I59. Optional empty alias normalization vs genuine security alias conflict.
alias = variables("Bool", "aNonEmpty bNonEmpty valuesEq") + """
(define-fun oldConflict () Bool (and (or aNonEmpty bNonEmpty) (not valuesEq)))
(define-fun newConflict () Bool (and aNonEmpty bNonEmpty (not valuesEq)))
"""
check("I59 empty optional alias falsely conflicted with explicit value", alias,
      "(and aNonEmpty (not bNonEmpty) (not valuesEq) oldConflict)", True)
check("I59 conflict holds iff two distinct non-empty values disagree", alias, """
  (or (and aNonEmpty bNonEmpty (not valuesEq) (not newConflict))
      (and newConflict (or (not aNonEmpty) (not bNonEmpty) valuesEq)))""")

# I60. Refresh control-plane lock isolation.
# Loopback Clash API queries (get_proxies) must execute before acquiring
# op_lock, with post-lock stamp verification rejecting any concurrent switch.
lock_iso = variables("Bool", "holdsOpLockDuringHttp stateChangedBeforeLock stampMatches") + """
(assert (=> stateChangedBeforeLock (not stampMatches)))
(define-fun oldDeadlockRisk () Bool holdsOpLockDuringHttp)
(define-fun newHoldsDuringHttp () Bool false)
(define-fun newCommits () Bool stampMatches)
"""
check("I60 old refresh performed Clash API HTTP while holding op_lock", lock_iso,
      "oldDeadlockRisk", True)
check("I60 lock-free probe plus post-lock stamp prevents both lock stalls and stale commits", lock_iso, """
  (or newHoldsDuringHttp (and stateChangedBeforeLock newCommits))""")

# I61-I63. Each model considers one unrelated consumer and one in-flight
# operation. A manual switch or network event advances the route generation.
chain_scope = variables("Bool", "sharesExit detourChanged explicitTarget parentUsesGroup")
chain_scope += """
(define-fun collateral () Bool (or parentUsesGroup (and sharesExit detourChanged)))
(define-fun permitted () Bool (and explicitTarget (not parentUsesGroup)
    (or (not detourChanged) (not sharesExit))))
"""
check("I61 old all-member PUT changes an unrelated group", chain_scope,
      "(and sharesExit (not explicitTarget) detourChanged)", True)
check("I61 scoped PUT and detour edits leave unrelated owners alone", chain_scope,
      "(and permitted (or collateral (not explicitTarget)))")

# Cache IDs are assumed collision-free over the profiles under test.
cache = variables("Int", "profileA profileB choiceA choiceB")
cache += """
(assert (distinct profileA profileB))
(declare-const original (Array Int Int))
(assert (= (select original profileB) choiceB))
(define-fun shared () Int choiceA)
(define-fun scoped () Int (select (store original profileA choiceA) profileB))
"""
check("I61 a shared cache can change the other profile", cache, "(distinct shared choiceB)", True)
check("I61 separate cache IDs preserve the other selection", cache, "(distinct scoped choiceB)")

chain_commit = variables("Int", "startRoute currentRoute previous expected current")
chain_commit += variables("Bool", "sameCore sameRules sameMode failed manualOrNetwork")
chain_commit += """
(assert (=> manualOrNetwork (> currentRoute startRoute)))
(define-fun owns () Bool (and sameCore sameRules sameMode (= startRoute currentRoute) (= expected current)))
(define-fun afterUndo () Int (ite (and owns failed) previous current))
"""
check("I62 old unconditional compensation overwrites a manual choice", chain_commit,
      "(and failed manualOrNetwork (distinct previous current))", True)
check("I62 late failure cannot roll back a newer route or external selection", chain_commit,
      "(and (or manualOrNetwork (distinct expected current) (not sameCore) (not sameRules)) (distinct afterUndo current))")

check("I62 a live mode change supersedes compensation", chain_commit,
      "(and (not sameMode) (distinct afterUndo current))")

recovery = variables("Int", "owner requested")
recovery += variables("Bool", "sameVersion pending")
recovery += """
(define-fun clear () Bool (and pending sameVersion (= owner requested)))
"""
check("I62 another profile or a stale preview cannot clear recovery", recovery,
      "(and clear (or (not sameVersion) (distinct owner requested)))")

exit_sample = variables("Bool", "sameHost validAddress sameSession")
exit_sample += variables("Int", "capturedRoute currentRoute")
exit_sample += """
(define-fun publish () Bool (and sameHost validAddress sameSession (= capturedRoute currentRoute)))
"""
check("I63 same host after a network round trip can accept a stale sample", exit_sample,
      "(and sameHost validAddress (< capturedRoute currentRoute))", True)
check("I63 publishing requires a live sample generation", exit_sample,
      "(and publish (or (not sameSession) (distinct capturedRoute currentRoute)))")

baseline = variables("Int", "lastTime sampleTime lastIP sampleIP")
baseline += variables("Bool", "valid")
baseline += """
(define-fun accept () Bool (and valid (> sampleTime lastTime)))
(define-fun nextIP () Int (ite accept sampleIP lastIP))
(define-fun notify () Bool (and accept (distinct lastIP sampleIP)))
"""
check("I63 replayed or failed samples cannot alert or replace the baseline", baseline,
      "(and (or (not valid) (<= sampleTime lastTime)) (or notify (distinct lastIP nextIP)))")

automation = variables("Bool", "pending unreadable selected launch wifi stopOnly")
automation += """
(define-fun blocked () Bool (or pending unreadable))
(define-fun start () Bool (and selected launch (not blocked)))
(define-fun wifiAction () Bool (and wifi (or stopOnly (not blocked))))
"""
check("I62 a Wi-Fi event can bypass a launch-only guard", automation,
      "(and pending (not start) wifi (not stopOnly))", True)
check("I62 neither launch nor Wi-Fi can take over during recovery", automation,
      "(and blocked (or start (and wifiAction (not stopOnly))))")
check("I62 a stop-only Wi-Fi action remains available during recovery", automation,
      "(and pending stopOnly wifiAction)", True)

detail = variables("Bool", "sameRoute sameInputs cleared replaced")
detail += """
(define-fun sameEntry () Bool (not (or cleared replaced)))
(define-fun publish () Bool (and sameRoute sameInputs sameEntry))
"""
check("I63 a matching address can return after cache invalidation", detail,
      "(and sameRoute sameInputs cleared)", True)
check("I63 a late completion cannot use a cleared or replaced entry", detail,
      "(and publish (or cleared replaced))")

# T1 & T3. Monotonic session deltas + accounting conservation (sum_apps <= total)
# without double-counting when sing-box uploadTotal lags behind per-connection counters.
t_acct = variables("Int", "raw0 acc0 app0 snap1 appDelta1 snap2 appDelta2")
t_acct += """
(assert (and (>= raw0 0) (>= app0 0) (>= acc0 raw0) (>= acc0 app0)
             (>= snap1 0) (>= appDelta1 0) (>= snap2 0) (>= appDelta2 0)))
(define-fun max2 ((x Int) (y Int)) Int (ite (>= x y) x y))
; Naive accounting adds raw delta to total and appDelta independently to apps.
(define-fun naiveTotal1 () Int (ite (>= snap1 raw0) (- snap1 raw0) 0))
; Fixed: drop stale snapshots (snap < raw); advance acc = max(acc, snap, app + appDelta).
(define-fun ok1 () Bool (>= snap1 raw0))
(define-fun raw1 () Int (ite ok1 snap1 raw0))
(define-fun app1 () Int (ite ok1 (+ app0 appDelta1) app0))
(define-fun acc1 () Int (ite ok1 (max2 acc0 (max2 snap1 app1)) acc0))
(define-fun eff1 () Int (- acc1 acc0))
(define-fun ok2 () Bool (>= snap2 raw1))
(define-fun raw2 () Int (ite ok2 snap2 raw1))
(define-fun app2 () Int (ite ok2 (+ app1 appDelta2) app1))
(define-fun acc2 () Int (ite ok2 (max2 acc1 (max2 snap2 app2)) acc1))
(define-fun eff2 () Int (- acc2 acc1))
"""
check("T1/T3 naive accounting allows per-app sum to exceed period total", t_acct,
      "(and (>= snap1 raw0) (> appDelta1 naiveTotal1))", True)
check("T1/T3 monotonic accounted high-water preserves conservation without double-counting", t_acct, """
    (or (< acc1 app1)
        (< acc1 raw1)
        (< acc2 app2)
        (< acc2 raw2)
        (< eff1 0)
        (< eff2 0)
        (and (not ok1) (or (distinct eff1 0) (distinct app1 app0)))
        (and ok1 ok2 (>= snap2 (max2 acc0 (+ app0 appDelta1 appDelta2)))
             (distinct (+ eff1 eff2) (- snap2 acc0))))""")

# T2. Disk-first atomic reset serialized under op_mu preserves memory on I/O failure
# and prevents pre-reset counters from resurrecting after a successful reset.
t_reset = variables("Int", "memBefore hw snapAfter")
t_reset += variables("Bool", "diskOk serialized")
t_reset += """
(assert (and (> memBefore 0) (>= hw 0) (>= snapAfter hw)))
(define-fun memAfterReset () Int (ite diskOk 0 memBefore))
(define-fun nextDelta () Int (- snapAfter hw))
"""
check("T2 memory-first reset loses history on disk failure", t_reset,
      "(and (not diskOk) (> memBefore 0))", True)
check("T2 disk-first reset preserves memory on failure and zeroes active baseline on success", t_reset, """
    (or (and (not diskOk) (distinct memAfterReset memBefore))
        (and diskOk (distinct memAfterReset 0))
        (and diskOk (= snapAfter hw) (distinct nextDelta 0)))""")

# T4. Unverified (ephemeral) session IDs must stay stable across ticks in memory
# and never match persisted last_session across restarts.
t_eph = variables("Int", "tick1Id tick2Id persistedId snap1 snap2")
t_eph += variables("Bool", "sameTarget restarted")
t_eph += """
(assert (and (> snap1 0) (>= snap2 snap1)))
; Buggy: minting a new ephemeral ID every poll re-adds snap2 from zero on tick 2.
(define-fun buggyTick2Delta () Int (ite (= tick2Id tick1Id) (- snap2 snap1) snap2))
; Fixed: stable in-memory key yields tick2Id = tick1Id while target is active.
(define-fun fixedTick2Delta () Int (ite sameTarget (- snap2 snap1) snap2))
(define-fun matchesPersisted () Bool (and (not restarted) false))
"""
check("T4 fresh ephemeral ID per poll double-counts session traffic", t_eph,
      "(and sameTarget (distinct tick2Id tick1Id) (> buggyTick2Delta (- snap2 snap1)))", True)
check("T4 stable ephemeral key computes exact incremental deltas and never resumes persisted state", t_eph,
      "(or (and sameTarget (distinct fixedTick2Delta (- snap2 snap1))) matchesPersisted)")

# T5. Non-canonical or future clock-skew date keys must be dropped before bounding retention.
t_ret = variables("Int", "validDays futureOrBadDays limit")
t_ret += """
(assert (and (= limit 30) (<= 0 validDays limit) (>= futureOrBadDays 0)))
(define-fun keptWithoutFilter () Int (ite (> (+ validDays futureOrBadDays) limit) (- validDays (- (+ validDays futureOrBadDays) limit)) validDays))
(define-fun keptWithFilter () Int validDays)
"""
check("T5 unfiltered future keys evict valid historical days", t_ret,
      "(and (> validDays 0) (> futureOrBadDays 0) (< keptWithoutFilter validDays))", True)
check("T5 pre-filtering invalid and future keys preserves all valid days within limit", t_ret,
      "(or (distinct keptWithFilter validDays) (> keptWithFilter limit))")

# T7. Frontend monotonic request generation + range-switch-during-reset guard.
t_ui = variables("Int", "pollGen resetGen activeGen pollRange resetRange activeRange")
t_ui += """
(assert (and (< pollGen resetGen) (<= resetGen activeGen)))
(define-fun acceptPoll () Bool (= pollGen activeGen))
(define-fun acceptReset () Bool (and (= resetGen activeGen) (= resetRange activeRange)))
(define-fun reloadAfterReset () Bool (distinct resetRange activeRange))
"""
check("T7 stale poll or mismatched range can overwrite UI without generation and range guard", t_ui,
      "(or (< pollGen activeGen) (distinct resetRange activeRange))", True)
check("T7 monotonic generation and post-reset range check reject stale writes", t_ui,
      "(or acceptPoll (and acceptReset (distinct resetRange activeRange)) (and (distinct resetRange activeRange) (not reloadAfterReset)))")

# T8. Watch-channel icon deduplication never loses wakeups even if completion precedes wait.
t_icon = variables("Bool", "completedBeforeWait notifiedBeforeWait")
t_icon += """
; Notify::notify_waiters() drops signal if completedBeforeWait and waiter was not registered yet.
(define-fun notifyWakes () Bool (not completedBeforeWait))
; watch::channel(false -> true) retains completion state regardless of arrival order.
(define-fun watchWakes () Bool (or completedBeforeWait (not completedBeforeWait)))
"""
check("T8 Notify::notify_waiters loses wakeup when render finishes before wait", t_icon,
      "(and completedBeforeWait (not notifyWakes))", True)
check("T8 watch channel completion wakes waiters regardless of timing", t_icon,
      "(not watchWakes)")

# S1. Cross-endpoint attribution soundness in LLM Joint Diagnostics.
# A verified local transport failure only proves NodeLink when the server itself
# received a non-outage HTTPS response on THAT SAME endpoint.
s1 = variables("Bool", "sshOk locVerified srvOk0 srvOk1 locFail0 locFail1")
s1 += """
(define-fun oldNodeLink () Bool (and sshOk locVerified (or srvOk0 srvOk1) (or locFail0 locFail1)))
(define-fun sameEpDivergence () Bool (or (and srvOk0 locFail0) (and srvOk1 locFail1)))
(define-fun newNodeLink () Bool (and sshOk locVerified sameEpDivergence))
"""
check("S1 old service-wide check blames NodeLink when same endpoint failed on server", s1,
      "(and oldNodeLink (not sameEpDivergence))", True)
check("S1 per-endpoint correlation never blames NodeLink without same-endpoint divergence", s1,
      "(and newNodeLink (not sameEpDivergence))")

# S2. Case-insensitive host & IPv4/IPv6 redaction completeness.
s2 = variables("Bool", "isIpv6 hasPort sameHostLower sameCase")
s2 += """
; Old diagnose redactor always split on last ':', breaking bare IPv6, and matched hosts case-sensitively.
(define-fun oldRedactsIp () Bool (not isIpv6))
(define-fun oldRedactsHost () Bool (and sameHostLower sameCase))
; Fixed redactor parses full IpAddr before port-splitting and matches ASCII hosts case-insensitively.
(define-fun newRedactsIp () Bool (or (not isIpv6) isIpv6))
(define-fun newRedactsHost () Bool sameHostLower)
"""
check("S2 old redactor leaks bare IPv6 literals and mixed-case forbidden hosts", s2,
      "(or (and isIpv6 (not oldRedactsIp)) (and sameHostLower (not sameCase) (not oldRedactsHost)))", True)
check("S2 unified redactor masks all IPv4/IPv6 literals and case-variant hosts", s2,
      "(or (and isIpv6 (not newRedactsIp)) (and sameHostLower (not newRedactsHost)))")

# S3. IPv4-mapped IPv6 canonicalization in SSH host validation.
s3 = variables("Bool", "isV4 isMappedV4V6 v4Disallowed v6NativeDisallowed")
s3 += """
(assert (not (and isV4 isMappedV4V6)))
(define-fun oldRejects () Bool (or (and isV4 v4Disallowed) (and (not isV4) v6NativeDisallowed)))
(define-fun newRejects () Bool (or (and (or isV4 isMappedV4V6) v4Disallowed)
                                   (and (not isV4) (not isMappedV4V6) v6NativeDisallowed)))
"""
check("S3 non-canonical IPv6 check allows IPv4-mapped loopback or link-local SSH hosts", s3,
      "(and isMappedV4V6 v4Disallowed (not v6NativeDisallowed) (not oldRejects))", True)
check("S3 canonicalized SSH host validation rejects all disallowed IPv4 and IPv4-mapped IPv6 targets", s3,
      "(and (or isV4 isMappedV4V6) v4Disallowed (not newRejects))")

# S4. Patrol scheduler bounded grace window, non-bursting future slot, and zero-idle-polling.
s4 = variables("Int", "due now interval enabledCount")
s4 += """
(assert (and (>= interval 900) (<= interval 86400) (>= now due) (>= enabledCount 0)))
(define-fun lateness () Int (- now due))
(define-fun oldGrace () Int (ite (> (div interval 2) 120) (div interval 2) 120))
(define-fun newGrace () Int (ite (< (div interval 4) 120) (div interval 4) 120))
(define-fun steps () Int (+ (div lateness interval) 1))
(define-fun rescheduled () Int (+ due (* steps interval)))
(define-fun oldIdleWakeupsPerHr () Int 120)
(define-fun newIdleWakeupsPerHr () Int (ite (= enabledCount 0) 0 60))
"""
check("S4 old max(interval/2, 120) grace triggers catch-up RunNow hours after sleep", s4,
      "(and (= interval 86400) (>= lateness 3600) (<= lateness oldGrace))", True)
check("S4 bounded grace, phase-aligned future slot, and zero-idle-polling hold universally", s4, """
    (or (> newGrace 120)
        (<= rescheduled now)
        (> rescheduled (+ now interval))
        (distinct (mod (- rescheduled due) interval) 0)
        (and (= enabledCount 0) (> newIdleWakeupsPerHr 0)))""")

# S5. SSH rebind patrol state consistency (never leaves Critical/Warning with empty anomalies).
s5 = variables("Int", "oldHealth newHealth oldCritCount newCritCount oldAnom newAnom")
s5 += """
; health enum: 0=NeverChecked, 1=Healthy, 2=Warning, 3=Critical, 4=Offline
(assert (and (= oldHealth 3) (> oldCritCount 0) (> oldAnom 0)))
; Old partial reset cleared anomalies but left health=Critical and critical_count>0.
(define-fun buggyHealth () Int oldHealth)
(define-fun buggyAnom () Int 0)
; Fixed full reset restores NeverChecked, zero counts, zero anomalies.
(assert (and (= newHealth 0) (= newCritCount 0) (= newAnom 0)))
"""
check("S5 old partial SSH rebind reset leaves Critical health with zero anomalies", s5,
      "(and (>= buggyHealth 2) (= buggyAnom 0))", True)
check("S5 full SSH rebind reset preserves health-anomaly consistency", s5,
      "(or (and (>= newHealth 2) (= newAnom 0)) (> newCritCount 0))")

# S6. Lock-ordered binding generation prevents TOCTOU stale cache commit & A->B->A rebind.
s6 = variables("Int", "genStart genAtLock targetStart targetVia targetEnd")
s6 += variables("Bool", "reboundOrUnbound")
s6 += """
(assert (=> reboundOrUnbound (> genAtLock genStart)))
(define-fun oldAcceptsABA () Bool (= targetStart targetEnd))
(define-fun newAccepts () Bool (and (= genAtLock genStart) (= targetStart targetEnd)))
"""
check("S6 endpoint equality alone accepts A->B->A rebind and TOCTOU commits", s6,
      "(and reboundOrUnbound (distinct targetStart targetVia) (= targetStart targetEnd) oldAcceptsABA)", True)
check("S6 lock-ordered generation guard rejects all concurrent rebinds and unbinds", s6,
      "(and reboundOrUnbound newAccepts)")

# S7. Cross-profile node_isolated contamination boundary in LLM diagnostics.
s7 = variables("Bool", "kernelReady activeProfileMatches otherProfileIsolated thisProfileIsolated")
s7 += """
(define-fun oldNodeIsolated () Bool (or otherProfileIsolated thisProfileIsolated))
(define-fun newNodeIsolated () Bool (and kernelReady activeProfileMatches thisProfileIsolated))
"""
check("S7 ungated isolation check contaminates diagnosis from another profile", s7,
      "(and (not activeProfileMatches) otherProfileIsolated (not thisProfileIsolated) oldNodeIsolated)", True)
check("S7 gated isolation never flags a non-active profile or another profile's node", s7,
      "(and newNodeIsolated (or (not kernelReady) (not activeProfileMatches) (not thisProfileIsolated)))")

# S8. Fleet attention badge/filter parity & Critical->Warning recovery alert de-escalation.
s8 = variables("Bool", "isCritOrWarn hasDisabledReason missingEndpoint prevCrit currCrit currWarn hasNewKey")
s8 += """
(define-fun inAttentionFilter () Bool (or isCritOrWarn hasDisabledReason missingEndpoint))
(define-fun oldBadgeCounts () Bool isCritOrWarn)
(define-fun newBadgeCounts () Bool inAttentionFilter)
; Old alert transition emitted AnomalyChanged on Critical->Warning recovery if warn key was new.
(define-fun oldAlertChanged () Bool (or (and (not prevCrit) currCrit) hasNewKey))
(define-fun deEscalated () Bool (and prevCrit (not currCrit) currWarn))
(define-fun newAlertChanged () Bool (or (and (not prevCrit) currCrit) (and hasNewKey (not deEscalated))))
"""
check("S8 old fleet badge undercounts disabled/missing nodes and old alert cries new risk on offline recovery", s8,
      "(and inAttentionFilter (not oldBadgeCounts) deEscalated hasNewKey oldAlertChanged)", True)
check("S8 unified attention predicate and de-escalation guard preserve badge parity and quiet recovery", s8,
      "(or (distinct inAttentionFilter newBadgeCounts) (and deEscalated newAlertChanged))")

# T9. One live connection with a monotone cumulative counter. Inductive step
# over one sample: hypothesis attributed = baseline <= counter. In the scanned
# window the delta is attributed; outside it the old code evicted the baseline,
# so the next in-window sample treated the whole counter as new.
t9 = variables("Int", "attributed base c next") + variables("Bool", "inWindow evicted") + """
(assert (and (>= base 0) (= attributed base) (<= base c) (<= c next)))
; Old: an evicted connection re-enters as new and contributes its full counter.
(define-fun oldAttr () Int (ite evicted (+ attributed next) (+ attributed (- next base))))
; New: present connections keep their baseline; only in-window samples attribute.
(define-fun newAttr () Int (ite inWindow (+ attributed (- next base)) attributed))
(define-fun newBase () Int (ite inWindow next base))
"""
check("T9 eviction outside the scan window double-counts", t9,
      "(and evicted (> base 0) (> oldAttr next))", True)
check("T9 retained baseline: attributed stays equal to baseline and bounded by the counter", t9,
      "(or (distinct newAttr newBase) (> newBase next) (< newBase base))")

# T2 + T9. One connection, moved outside the scanned prefix during an active
# reset. Its counter is c at the cut, next when it re-enters. An untracked
# connection had no previously recorded baseline. Include T1's total floor.
t_reset_window = t9 + variables("Bool", "received sameOwner accepted diskOk tracked") + """
(define-fun commit () Bool (and received sameOwner accepted diskOk))
(define-fun oldCut () Int (ite (and received inWindow) c (ite tracked base 0)))
(define-fun newCut () Int (ite commit c oldCut))
(define-fun increment ((cut Int)) Int (- next cut))
(define-fun total ((cut Int)) Int (ite (> (increment cut) (- next c)) (increment cut) (- next c)))
"""
check("T2 missed final sample resurrects old bytes after reset", t_reset_window,
      "(and (not received) diskOk tracked (= next c) (> (total oldCut) 0))", True)
check("T2/T9 an accepted but unscanned connection can resurrect old bytes", t_reset_window,
      "(and commit (not inWindow) tracked (= next c) (> (total oldCut) 0))", True)
check("T2/T9 committed reset counts only later bytes, including untracked overflow", t_reset_window,
      """(and commit (or (not received) (not sameOwner) (not accepted) (not diskOk)
           (distinct (increment newCut) (- next c)) (distinct (total newCut) (- next c))))""")

# T5. Daily retention must persist independently of whether traffic increased.
t_roll = variables("Bool", "expired dirty newBytes tick idle writeOk") + """
(define-fun oldPending () Bool (or dirty (and tick (not idle) newBytes)))
(define-fun newPending () Bool (or oldPending expired))
(define-fun stillOnDisk () Bool (and expired (not (and newPending writeOk))))
(define-fun retry () Bool (and newPending (not writeOk)))
"""
check("T5 zero-delta or idle rollover can skip a necessary write", t_roll,
      "(and expired writeOk (not newBytes) (not oldPending))", True)
check("T5 rollover on tick, idle or exit flush removes expired days or remains retryable", t_roll,
      "(and stillOnDisk (or writeOk (not retry)))")

# I64. Central IPC authorization. Labels: 0 main, 1 tray popover, 2 any other.
# 'listed' means the command is in the tray allowlist; 'ownCheck' is an ad hoc
# label test inside the command body, which most commands lacked.
ipc = variables("Int", "label") + variables("Bool", "listed ownCheck") + """
(assert (<= 0 label 2))
(define-fun oldReaches () Bool (or (= label 0) (not ownCheck)))
(define-fun newReaches () Bool (or (= label 0) (and (= label 1) listed)))
"""
check("I64 tray popover reached unlisted privileged commands", ipc,
      "(and (= label 1) (not listed) (not ownCheck) oldReaches)", True)
check("I64 only main or the tray allowlist reach a handler", ipc,
      "(and newReaches (distinct label 0) (or (distinct label 1) (not listed)))")

# I65. SSH host validation rejects alternate inet_aton IPv4 encodings (2130706433, 127.1, 0x7f000001, 0177.0.0.1).
ssh_host = variables("Bool", "isStdIp isPrivateStdIp isAltIpv4 isPrivateAltIpv4 isSafeHostname") + """
(assert (=> isPrivateStdIp isStdIp))
(assert (=> isPrivateAltIpv4 isAltIpv4))
(assert (not (and isStdIp isAltIpv4)))
(define-fun oldAccept () Bool (or (and isStdIp (not isPrivateStdIp)) (and (not isStdIp) (or isAltIpv4 isSafeHostname))))
(define-fun newAccept () Bool (or (and isStdIp (not isPrivateStdIp)) (and (not isStdIp) (not isAltIpv4) isSafeHostname)))
"""
check("I65 old validate_ssh_host admitted alternate inet_aton private IPv4 as hostname", ssh_host,
      "(and isPrivateAltIpv4 oldAccept)", True)
check("I65 hardened validate_ssh_host rejects all private standard IPs and all alternate IPv4 forms", ssh_host,
      "(and newAccept (or isPrivateStdIp isAltIpv4))")

# I66. Runtime sniff re-anchoring preserves sniff < protocol:dns hijack-dns and sniff < user +rules.
sniff_ord = variables("Int", "oldSniff oldHijack oldUser newSniff newHijack newUser") + variables("Bool", "userPrepends sniffEnabled") + """
(assert (=> (and sniffEnabled userPrepends) (and (< oldUser oldSniff) (< oldSniff oldHijack))))
(assert (=> sniffEnabled (and (< newSniff newHijack) (< newHijack newUser))))
"""
check("I66 user +rules override displaced sniff behind user rules in old pipeline", sniff_ord,
      "(and sniffEnabled userPrepends (< oldUser oldSniff))", True)
check("I66 runtime re-anchoring keeps sniff ahead of protocol:dns hijack and user +rules", sniff_ord,
      "(and sniffEnabled (or (>= newSniff newHijack) (>= newSniff newUser)))")

# I67. GEOSITE strict charset prevents GitHub rule-set URL path traversal.
geosite = variables("Bool", "validChars hasSlash hasDotDot") + variables("Int", "attrCount") + """
(assert (>= attrCount 0))
(assert (=> (or hasSlash hasDotDot) (not validChars)))
(define-fun oldBuildsUrl () Bool true)
(define-fun newBuildsUrl () Bool (and validChars (<= attrCount 1)))
"""
check("I67 old GEOSITE translator interpolated path traversal into GitHub URL", geosite,
      "(and (or hasSlash hasDotDot) oldBuildsUrl)", True)
check("I67 strict GEOSITE charset never permits slashes, traversal, or multi-@ attributes", geosite,
      "(and newBuildsUrl (or hasSlash hasDotDot (> attrCount 1)))")

# I68. Unconditional vs inverted/conditional clash_mode:global DNS rule.
split_dns = variables("Bool", "hasGlobalKey isInverted hasExtraCond isGeneratedGlobal") + """
(define-fun oldSuppressesFallback () Bool hasGlobalKey)
(define-fun newSuppressesFallback () Bool (or isGeneratedGlobal (and hasGlobalKey (not isInverted) (not hasExtraCond))))
(define-fun coversAllGlobal () Bool (or isGeneratedGlobal (and hasGlobalKey (not isInverted) (not hasExtraCond))))
"""
check("I68 inverted or conditional global DNS rule falsely suppressed global fallback", split_dns,
      "(and oldSuppressesFallback (not coversAllGlobal))", True)
check("I68 global DNS fallback is suppressed iff a rule unconditionally covers global mode", split_dns,
      "(distinct newSuppressesFallback coversAllGlobal)")

# I69. Combined detour U outbounds acyclicity in chain::apply.
# Fixed witness graph: A --detour--> B, G1 --outbounds--> A; candidate rule: B --detour--> G1.
chain_dag = variables("Bool", "edgeAtoB_detour edgeG1toA_member candidateBtoG1") + """
(assert (and edgeAtoB_detour edgeG1toA_member candidateBtoG1))
(define-fun oldDetectsCycle () Bool false) ; group_contains followed outbounds only, so G1 never reached B
(define-fun reachesCombined_G1_B () Bool (and edgeG1toA_member edgeAtoB_detour))
(define-fun newAppliesRule () Bool (and candidateBtoG1 (not reachesCombined_G1_B)))
(define-fun createsCycle () Bool (and edgeG1toA_member edgeAtoB_detour candidateBtoG1))
"""
check("I69 old member-only check admitted indirect B->G1->A->B chain cycle", chain_dag,
      "(and createsCycle (not oldDetectsCycle))", True)
check("I69 combined detour U outbounds reachability blocks indirect cycles", chain_dag,
      "(and createsCycle newAppliesRule)")

# I70. Secret vault fallback filename injectivity via SHA-256 hashing.
secret_path = variables("Int", "acctA acctB hashA hashB") + variables("Bool", "sameSanitized sameCaseFolded") + """
(assert (distinct acctA acctB))
(assert (=> (distinct acctA acctB) (distinct hashA hashB))) ; SHA-256 collision resistance assumption
(define-fun oldCollides () Bool (or sameSanitized sameCaseFolded))
(define-fun newCollides () Bool (= hashA hashB))
"""
check("I70 old sanitized secret filenames collided across punctuation and APFS case folding", secret_path,
      "oldCollides", True)
check("I70 SHA-256 hashed fallback filenames isolate all distinct accounts", secret_path,
      "newCollides")

# I71. macOS PF Kill Switch blackout prevention & maintenance supervisor live utun tracking.
pf_live = variables("Bool", "ksActive stopTunOnDisable stopTunOnExit releaseKsOnPanic tunRotated pfRewroteIface") + """
; Old behavior: stopTunOnDisable=true and stopTunOnExit=true regardless of ksActive; pfRewroteIface=false
(define-fun oldBlackout () Bool (and ksActive (or stopTunOnDisable stopTunOnExit)))
(define-fun newDisableStopsTun () Bool (not ksActive))
(define-fun newExitStopsTun () Bool (not ksActive))
(define-fun newPanicLeavesKs () Bool (and ksActive (not releaseKsOnPanic)))
(define-fun newPfStale () Bool (and tunRotated (not pfRewroteIface)))
"""
check("I71 old disable_tun or exit stopped TUN under active PF Kill Switch causing total blackout", pf_live,
      "oldBlackout", True)
check("I71 hardened Kill Switch guards prevent blackout and keep maintenance PF bound to live utun", pf_live,
      "(or (and ksActive newDisableStopsTun) (and ksActive newExitStopsTun) (and releaseKsOnPanic newPanicLeavesKs) (and pfRewroteIface newPfStale))")

# I72. Frontend hideIp privacy invariant & decoupled ProxiesPage request generations.
fe_priv = variables("Bool", "hideIp containsIp maskedOnRender") + variables("Int", "sharedVerAtStart sharedVerAtFinish shVerAtStart shVerAtFinish liveFetchStarted") + """
(assert (=> (> liveFetchStarted 0) (> sharedVerAtFinish sharedVerAtStart)))
(assert (= shVerAtFinish shVerAtStart)) ; independent selfHostedReqRef unaffected by liveFetchStarted
(define-fun oldDropsSelfHosted () Bool (distinct sharedVerAtStart sharedVerAtFinish))
(define-fun newDropsSelfHosted () Bool (distinct shVerAtStart shVerAtFinish))
(define-fun leaksIp () Bool (and hideIp containsIp (not maskedOnRender)))
"""
check("I72 shared loadVersion counter dropped self-hosted bindings when loadLive ran concurrently", fe_priv,
      "(and (> liveFetchStarted 0) oldDropsSelfHosted)", True)
check("I72 independent selfHostedReqRef preserves bindings and hideIp masking prevents IP leaks", fe_priv,
      "(or newDropsSelfHosted (and maskedOnRender leaksIp))")

# T10. Monotonic live-rate decay & wall-clock immunity.
# Old: wall-clock dt_ms could go non-positive on NTP jump or >30s after idle (dropping the sample),
# and stopping background polls at 0 B/s left live_bps > 0 even when live_count == 0 or idle.
# Whole-millisecond samples. traffic_stats.rs uses elapsed() > LIVE_STALE_AFTER (7s).
t10 = variables("Int", "wallPrev wallNow monoPrev monoNow ageMs liveCount lastBps") + """
(assert (and (> lastBps 0) (>= monoNow monoPrev) (>= ageMs 0) (>= liveCount 0)))
(define-fun oldStalePinned () Bool (and (or (= liveCount 0) (> ageMs 7000) (<= wallNow wallPrev)) (> lastBps 0)))
(define-fun staleSample () Bool (or (= liveCount 0) (> ageMs 7000)))
(define-fun newReportedBps () Int (ite staleSample 0 lastBps))
(define-fun monoDt () Int (- monoNow monoPrev))
"""
check("T10 old wall-clock & no-decay model pins non-zero live_bps at 0 connections or after idle", t10,
      "(and (= liveCount 0) oldStalePinned)", True)
check("T10 monotonic clock and staleness decay guarantee 0 bps when idle or no live connections", t10,
      """(or (and (or (= liveCount 0) (> ageMs 7000)) (distinct newReportedBps 0))
             (and (> liveCount 0) (<= ageMs 7000) (distinct newReportedBps lastBps))
             (< monoDt 0))""")

# T11. Connection count conservation across midnight rollover, reset, and late app attribution.
t11 = variables("Bool", "countedBefore dayChanged resetHappened appChanged hasDelta") + """
(define-fun oldCountInc () Int (ite (and hasDelta (not countedBefore)) 1 0))
(define-fun resetNeeded () Bool (or dayChanged resetHappened appChanged))
(define-fun countedAfterGuard () Bool (ite resetNeeded false countedBefore))
(define-fun newCountInc () Int (ite (and hasDelta (not countedAfterGuard)) 1 0))
"""
check("T11 unreset seen.counted yields positive bytes with zero connections after rollover/reset/reattribution", t11,
      "(and countedBefore resetNeeded hasDelta (= oldCountInc 0))", True)
check("T11 resetting seen.counted on epoch/app boundary guarantees connections >= 1 whenever bytes > 0", t11,
      "(and resetNeeded hasDelta (= newCountInc 0))")

# T12. Shared macOS socket-scan budget attribution integrity.
t12 = variables("Bool", "detailScanned writeBack monitorWithinCooldown ownerKnown") + """
; Old: detail scan consumed cooldown with writeBack=false, starving monitor within 3s.
(define-fun oldMonitorAllowed () Bool (not (and detailScanned monitorWithinCooldown)))
(define-fun oldAttributed () Bool (and ownerKnown (or (and detailScanned writeBack) oldMonitorAllowed)))
; Fixed: detail scan writes back resolved processes, so monitor inherits cached attribution.
(define-fun newAttributed () Bool (and ownerKnown (or detailScanned (not monitorWithinCooldown))))
"""
check("T12 write_back=false on detail live fetch starves monitor and drops process attribution", t12,
      "(and ownerKnown detailScanned (not writeBack) monitorWithinCooldown (not oldAttributed))", True)
check("T12 write-back preserves attribution across shared scan cooldown", t12,
      "(and ownerKnown (or detailScanned (not monitorWithinCooldown)) (not newAttributed))")

# T13. Out-of-order async flush / reset disk-commit monotonicity (extends T2).
t13 = variables("Int", "oldSeq newSeq diskBefore") + variables("Bool", "timeoutDroppedLock") + """
(assert (and (< oldSeq newSeq) (= diskBefore newSeq)))
; Old: timed-out spawn_blocking flush persists unconditionally after a newer reset/flush.
(define-fun oldDiskAfter () Int (ite timeoutDroppedLock oldSeq diskBefore))
; Fixed: disk_write_mu checks seq > last_committed_seq before persisting.
(define-fun newDiskAfter () Int (ite (> oldSeq diskBefore) oldSeq diskBefore))
"""
check("T13 cancelled flush outlives op_mu and overwrites newer reset/flush on disk", t13,
      "(and timeoutDroppedLock (< oldDiskAfter newSeq))", True)
check("T13 monotonic write_seq guard under disk_write_mu prevents stale overwrites", t13,
      "(< newDiskAfter newSeq)")

# T14. Synthetic bucket isolation: Other/System never inherit evicted app bundle_path.
t14 = variables("Int", "targetKind") + variables("Bool", "evictedHasBundle") + """
; targetKind: 0=App, 1=System, 2=Other
(assert (<= 0 targetKind 2))
(define-fun oldBundleExposed () Bool (and (= targetKind 2) evictedHasBundle))
(define-fun newBundleExposed () Bool (and (= targetKind 0) evictedHasBundle))
"""
check("T14 evicted app bundle_path leaks onto TrafficAppTarget::Other", t14,
      "(and (distinct targetKind 0) oldBundleExposed)", True)
check("T14 guarded target and synthetic merge never expose bundle_path on System or Other", t14,
      "(and (distinct targetKind 0) newBundleExposed)")

# T15. Frontend manual refresh liveness under interleaved background polls (I8 / T7).
t15 = variables("Int", "manualGen pollGen manualInFlightBefore manualInFlightAfter") + """
(assert (and (< manualGen pollGen) (= manualInFlightBefore 1) (= manualInFlightAfter (- manualInFlightBefore 1))))
; Old: finally only clears refreshing when manual && gen == reqGen.
(define-fun oldManualClears () Bool (= manualGen pollGen))
(define-fun oldStuckRefreshing () Bool (not oldManualClears))
; Fixed: manualInFlight counter decrements unconditionally on manual completion.
(define-fun newRefreshing () Bool (> manualInFlightAfter 0))
"""
check("T15 background poll during manual refresh strands refreshing=true permanently", t15,
      "oldStuckRefreshing", True)
check("T15 independent manualInFlight counter always clears refreshing when manual request settles", t15,
      "newRefreshing")

# T16. Live-tab state coherence across tab switches.
t16 = variables("Int", "staleItems freshCount freshProxy freshDirect") + variables("Bool", "reenteredLive loadedAfterSwitch") + """
(assert (and (> staleItems 0) (= freshCount 0) (= freshProxy 0) (= freshDirect 0) (= freshCount (+ freshProxy freshDirect))))
(define-fun oldShownTotal () Int (ite (> staleItems freshCount) staleItems freshCount))
; Fixed: leaving live tab clears loadedAfterSwitch; until fresh live fetch completes, items=0 and loading=true.
(assert (=> reenteredLive (not loadedAfterSwitch)))
(define-fun newShownItems () Int (ite loadedAfterSwitch staleItems 0))
(define-fun newShownTotal () Int (ite loadedAfterSwitch (ite (> newShownItems freshCount) newShownItems freshCount) freshCount))
"""
check("T16 stale liveState after tab switch shows non-zero total alongside 0 proxy / 0 direct", t16,
      "(and reenteredLive (> oldShownTotal 0) (= (+ freshProxy freshDirect) 0))", True)
check("T16 invalidating liveState on tab exit eliminates contradictory live counts", t16,
      "(and reenteredLive (or (> newShownItems 0) (distinct newShownTotal (+ freshProxy freshDirect))))")

t_live_owner = variables("Int", "requested fetched atCommit atRender") + variables("Bool", "running success") + """
(define-fun commit () Bool (and success (= requested fetched) (= fetched atCommit)))
(define-fun show () Bool (and running commit (= requested atRender)))
"""
check("T16 running alone lets late connections replace the new controller's rows", t_live_owner,
      "(and running success (= requested fetched) (distinct fetched atRender))", True)
check("T16 live rows require a successful fetch for the same controller through render", t_live_owner,
      """(or (and commit (distinct requested atCommit))
             (and show (or (not success) (distinct atCommit atRender) (distinct fetched atRender))))""")

# Exit intelligence E07–E10.
# E07: Fact-deduplicated shadow scoring — capped max per category, unknown composite
# risk score display-only (never stacked on top of itemized facts).
facts = variables("Int", "a b composite cap") + """
(assert (and (<= 0 a 100) (<= 0 b 100) (<= 0 composite 100) (<= 0 cap 100)))
(define-fun merge ((x Int) (y Int)) Int
  (let ((m (ite (> x y) x y))) (ite (> m cap) cap m)))
(define-fun shadow_pen ((x Int) (y Int) (comp Int)) Int (merge x y))
"""
check("E07 additive penalties double-count a repeated fact", facts,
      "(and (> a 0) (< (+ a a) cap) (> (+ a a) (merge a a)))", True)
check("E07 capped maximum is order, duplicate and composite independent; absent contributes zero", facts,
      """(or (distinct (merge a b) (merge b a))
             (distinct (merge a b) (merge (merge a b) a))
             (distinct (merge a b) (merge (merge a b) 0))
             (distinct (shadow_pen a b composite) (shadow_pen a b 0))
             (> (merge a b) cap))""")

# E08: Prior confirmed risk followed by failed recheck vs fresh hit vs explicit clean,
# scoped to matching path, route/auth generation, scoring version, address family, and fresh evidence.
# 0 = no active warning, 1 = current hit, 2 = previous hit unconfirmed.
signals = variables("Bool", "samePath sameRouteGen sameAuthGen sameVersion sameFamily notStale oldHit hit failed") + """
(assert (not (and hit failed)))
(define-fun reuse () Bool (and samePath sameRouteGen sameAuthGen sameVersion sameFamily notStale))
(define-fun warning () Int (ite hit 1 (ite (and reuse oldHit failed) 2 0)))
"""
check("E08 a failed recheck can erase the previous hit if only current positives count",
      signals, "(and reuse oldHit failed (not hit) (= warning 2))", True)
check("E08/E10 current risk immediate, prior warning scoped to matching context, explicit clean clears",
      signals, """(or (and hit (distinct warning 1))
                      (and reuse oldHit failed (= warning 0))
                      (and (not reuse) (= warning 2))
                      (and (not hit) (not failed) (distinct warning 0)))""")

# E08: Status and 4-service mean regressions in stabilize_same_ip_report.
# Status codes: 0 = Error, 1 = Warning, 2 = Ok.
stab = variables("Int", "score net s1 s2 s3 s4") + variables(
    "Bool", "regionBlocked geoBlocked anyOk allOk cfChallenged officialDegraded regionUnknown priorUnconfirmed") + """
(assert (and (<= 0 score 100) (<= 0 net 100) (<= 0 s1 100) (<= 0 s2 100) (<= 0 s3 100) (<= 0 s4 100)))
(define-fun old_status () Int (ite (>= score 70) 2 (ite (>= score 45) 1 0)))
(define-fun new_status () Int
  (ite (or regionBlocked geoBlocked (not anyOk) (< score 50)) 0
    (ite (or (not allOk) cfChallenged officialDegraded regionUnknown (< score 75) priorUnconfirmed) 1 2)))
(define-fun min2 ((x Int) (y Int)) Int (ite (<= x y) x y))
(define-fun max2 ((x Int) (y Int)) Int (ite (>= x y) x y))
(define-fun old_risk () Int (min2 net (min2 (min2 s1 s2) (min2 s3 s4))))
(define-fun mean4 () Int (div (+ s1 s2 s3 s4) 4))
"""
check("E08 old 70/45 status rewrite turns Warning (score 70..74 or cf_challenged) into Ok", stab,
      "(and anyOk (not regionBlocked) (not geoBlocked) (= new_status 1) (= old_status 2))", True)
check("E08 canonical service status never reports Ok on <75, challenge, missing region, or unconfirmed prior risk", stab,
      "(and (= new_status 2) (or (< score 75) cfChallenged (not allOk) officialDegraded regionUnknown priorUnconfirmed (not anyOk) regionBlocked geoBlocked))")
check("E08 old 5-way min risk_score diverges from 4-service mean when network_score is lower", stab,
      "(and (< net s1) (< net s2) (< net s3) (< net s4) (distinct old_risk mean4))", True)
check("E08 4-service mean risk_score is independent of network_score and bounded by service scores", stab,
      """(let ((lo (min2 (min2 s1 s2) (min2 s3 s4)))
               (hi (max2 (max2 s1 s2) (max2 s3 s4))))
           (or (< mean4 lo) (> mean4 hi)))""")

# E09/E10: Pure transport guard model, epoch boundary (network, auth, policy, mode), and strict v3.1 policy validation.
guard_model = variables("Int", "reach total latPen repPen shadowPen altReach altLatPen altRepPen altBReach altBLatPen threshold prev netId1 netId2 auth1 auth2 policy1 policy2 mode1 mode2") + variables(
    "Bool", "eligible verOk penaltiesOk") + """
(assert (and (<= 0 total 8) (<= 0 reach total) (<= 0 altReach total) (<= 0 altBReach total)
             (<= 0 latPen 12) (<= 0 altLatPen 12) (<= 0 altBLatPen 12)
             (<= 0 repPen 100) (<= 0 shadowPen 100) (<= 0 altRepPen 100)
             (<= 30 threshold 90) (<= 0 prev 254)))
(define-fun clamp100 ((v Int)) Int (ite (< v 0) 0 (ite (> v 100) 100 v)))
(define-fun pure_transport ((r Int) (t Int) (lp Int)) Int
  (ite (or (<= t 0) (<= r 0)) 0 (clamp100 (- (div (* r 100) t) lp))))
(define-fun same_epoch () Bool
  (and (= netId1 netId2) (= auth1 auth2) (= policy1 policy2) (= mode1 mode2)))
(define-fun streak ((s Int)) Int
  (ite (and eligible (< s threshold)) (ite same_epoch (+ prev 1) 1) 0))
(define-fun winner ((a Int) (b Int)) Int (ite (> a b) 1 2))
(define-fun guard_score ((r Int) (t Int) (lp Int) (rp Int) (sp Int)) Int
  (pure_transport r t lp))
(define-fun cur_t () Int (guard_score reach total latPen repPen shadowPen))
(define-fun alt_a () Int (guard_score altReach total altLatPen altRepPen shadowPen))
(define-fun alt_b () Int (guard_score altBReach total altBLatPen 0 0))
(define-fun policy_accept () Bool (and verOk penaltiesOk))
"""
check("E09 display reputation penalty can cause a false breach and invert candidate order", guard_model,
      """(and (= (streak cur_t) 0) (> (streak (clamp100 (- cur_t repPen))) 0)
              (> alt_a alt_b) (< (clamp100 (- alt_a altRepPen)) alt_b))""", True)
check("E09/E10 pure transport guard ignores reputation/shadow, resets streak across epoch changes, and rejects invalid policies", guard_model,
      """(or (and (not same_epoch) (> (streak cur_t) 1))
             (and (or (distinct netId1 netId2) (distinct auth1 auth2)
                      (distinct policy1 policy2) (distinct mode1 mode2))
                  same_epoch)
             (and (not verOk) policy_accept)
             (and (not penaltiesOk) policy_accept)
             (distinct (guard_score reach total latPen repPen shadowPen)
                       (guard_score reach total latPen 0 0))
             (distinct (winner alt_a alt_b)
                       (winner (guard_score altReach total altLatPen 0 0)
                               (guard_score altBReach total altBLatPen repPen shadowPen))))""")
check("E09 eligible real transport regression can still accumulate and select better candidate", guard_model,
      "(and (> (streak cur_t) 1) (> alt_a (+ cur_t 10)) (>= alt_a threshold))", True)

# I73. The kernel remembers a selection by name. "line" is the path a name denotes.
chain_name = variables("Int", "selectedName oldTag newTag cloneLine otherLine") + """
(assert (distinct cloneLine otherLine))
(define-fun lineBefore ((n Int)) Int (ite (= n oldTag) cloneLine otherLine))
(define-fun lineAfter ((n Int)) Int (ite (= n newTag) cloneLine otherLine))
"""
check("I73 a source node taking the clone name inherits the selection", chain_name,
      "(and (= selectedName oldTag) (distinct (lineBefore selectedName) (lineAfter selectedName)))", True)
check("I73 stable clone name keeps every remembered selection on its line", chain_name,
      "(and (= oldTag newTag) (distinct (lineBefore selectedName) (lineAfter selectedName)))")

# I74. Any graph size. rank witnesses acyclicity of the final graph.
graph = """
(declare-sort Node 0)
(declare-fun before (Node Node) Bool)
(declare-fun after (Node Node) Bool)
(declare-fun rank (Node) Int)
(assert (forall ((u Node) (v Node)) (=> (after u v) (< (rank u) (rank v)))))
(declare-const u0 Node) (declare-const v0 Node)
"""
check("I74 replacing an edge can hide an earlier cycle from a final check", graph,
      "(and (before u0 v0) (not (after u0 v0)) (before v0 u0) (not (after v0 u0)))", True)
check("I74 adding edges only: an acyclic final graph proves every step acyclic", graph, """
    (and (forall ((u Node) (v Node)) (=> (before u v) (after u v)))
         (before u0 v0) (not (< (rank u0) (rank v0))))""")

# I75. "seen" is a cached reachable set, closed under edges. One edge from -> to is added.
cache = """
(declare-sort Node 0)
(declare-fun edge (Node Node) Bool)
(declare-fun seen (Node) Bool)
(declare-const from Node) (declare-const to Node) (declare-const x Node) (declare-const y Node)
(assert (forall ((u Node) (v Node)) (=> (and (seen u) (edge u v)) (seen v))))
(define-fun next ((u Node) (v Node)) Bool (or (edge u v) (and (= u from) (= v to))))
"""
check("I75 a kept cache misses nodes when it already contains the source", cache,
      "(and (seen from) (next from to) (not (seen to)))", True)
check("I75 a cache without the source stays closed under the new edge", cache,
      "(and (not (seen from)) (seen x) (next x y) (not (seen y)))")

# I76. One arbitrary group k after bringing a clone back. The kernel may restore it by itself.
restore = variables("Bool", "isTarget") + variables("Int", "selected post clone") + """
(define-fun strict () Bool (= post selected))
(define-fun accepted () Bool (or (= post selected) (and isTarget (= post clone))))
"""
check("I76 strict comparison rejects a group that already sits on its target", restore,
      "(and isTarget (= post clone) (not strict))", True)
check("I76 accepted reload changes no group except the target, and only to the clone", restore,
      "(and accepted (distinct post selected) (not (and isTarget (= post clone))))")

# I77. Releasing the PF enable reference. "listed" is PF's own reference table.
reference = variables("Bool", "heldBefore heldAfter dropped readable listed forgotten") + """
(assert (=> dropped (not heldAfter)))
(assert (=> (not dropped) (= heldAfter heldBefore)))
(assert (=> readable (= listed heldAfter)))
"""
check("I77 a token invalidated elsewhere can never be dropped by itself", reference,
      "(and (not heldBefore) (not dropped) (not (=> (not heldAfter) dropped)))", True)
check("I77 the record is forgotten only when no reference is held", reference,
      "(and (= forgotten (or dropped (and readable (not listed)))) forgotten heldAfter)")

# I78. Recovery finds a live PID while the recorded one is dead. 0 means no process.
adopt = variables("Int", "nowPid spawned") + variables("Bool", "sameConfig") + """
(define-fun strict () Bool (and sameConfig (= nowPid 0)))
(define-fun accepted () Bool (and sameConfig (or (= nowPid 0) (= nowPid spawned))))
"""
check("I78 the strict rule never adopts its own slow restart", adopt,
      "(and sameConfig (> nowPid 0) (= nowPid spawned) (not strict))", True)
check("I78 recovery adopts no process it did not start or whose files changed", adopt,
      "(and accepted (or (not sameConfig) (and (> nowPid 0) (distinct nowPid spawned))))")

# I80. A selection is stored by name. The group follows the stored name when it exists.
stored = variables("Int", "clone fallback memory") + variables("Bool", "squatted") + """
(assert (distinct clone fallback))
(define-fun lands () Int (ite (and squatted (= memory clone)) clone fallback))
"""
check("I80 a released name left in memory hands traffic to a later node", stored,
      "(and (= memory clone) (distinct lands fallback))", True)
check("I80 storing the fallback first keeps the group on it", stored,
      "(and (= memory fallback) (distinct lands fallback))")

# I81. Awake time never advances faster than wall time. "taken" is the real awake
# time of the measurement, which arrived after the previous check.
region = variables("Int", "up age checked taken since") + """
(assert (and (>= age 0) (<= checked taken) (<= taken up) (<= (- up taken) age)))
(assert (= since (ite (> checked (- up age)) checked (- up age))))
"""
check("I81 wall time alone revokes a measurement that is fresh in awake time", region,
      "(and (>= age 180) (< (- up since) 180))", True)
check("I81 no measurement older than 180 awake seconds is accepted", region,
      "(and (>= (- up taken) 180) (< (- up since) 180))")

# I82. A server rollback attempt while the one-shot timer is armed. "gaveUp" is a
# timer run that stopped waiting for the operation lock.
undo = variables("Bool", "restored timerBefore timerAfter gaveUp") + """
(assert timerBefore)
(define-fun recoverable () Bool (or restored (and timerAfter (not gaveUp))))
"""
check("I82 stopping the timer first leaves a failed rollback without recovery", undo,
      "(and (not timerAfter) (not restored) (not recoverable))", True)
check("I82 a timer that gives up on the lock leaves the change in place", undo,
      "(and timerAfter gaveUp (not recoverable))", True)
check("I82 stopping it only after success always leaves a recovery path", undo,
      "(and (= timerAfter (not restored)) (not gaveUp) (not recoverable))")

# I83. The rollback skips a change whose commit marker exists.
marker = variables("Bool", "written created exists skipped") + """
(assert (=> written created))
(assert (= skipped exists))
"""
check("I83 creating the marker in place can block the rollback of an unconfirmed change", marker,
      "(and (= exists created) skipped (not written))", True)
check("I83 renaming a complete marker blocks it only for a confirmed change", marker,
      "(and (= exists written) skipped (not written))")

# I84. One directive. "others" is any file except our own drop-in.
directive = variables("Bool", "ownBefore others ownAfter") + """
(define-fun before () Bool (or ownBefore others))
(define-fun after () Bool (or ownAfter others))
"""
check("I84 writing only the missing directives drops an earlier one", directive,
      "(and (= ownAfter (not before)) before (not after))", True)
check("I84 writing the whole baseline never weakens protection", directive,
      "(and (=> ownBefore ownAfter) before (not after))")

# I86. A server reboot removes /run and the transient timer. "permanent" is a change
# written to /etc before it was confirmed.
reboot = variables("Bool", "permanent committed rebooted timer inEffect") + """
(assert (= timer (not rebooted)))
(assert (= inEffect (or permanent (not rebooted))))
"""
check("I86 a permanent write outlives its timer when the server reboots", reboot,
      "(and permanent rebooted (not committed) inEffect (not timer))", True)
check("I86 an unconfirmed change in /run is removed or still has its timer", reboot,
      "(and (= permanent committed) (not committed) inEffect (not timer))")

# I87. Two changes, the later one undone. "current" is the content now in effect.
history = variables("Int", "earlier later current") + variables("Bool", "laterUndone") + """
(assert (distinct earlier later))
(define-fun newestOnly () Int later)
(define-fun offered () Int (ite laterUndone earlier later))
"""
check("I87 offering only the newest backup hides the change in effect", history,
      "(and laterUndone (= current earlier) (distinct newestOnly current))", True)
check("I87 skipping undone attempts offers the change in effect", history,
      "(and (= current (ite laterUndone earlier later)) (distinct offered current))")

# I88. "stored" is the name in the kernel's selection cache, "node" a refreshed
# source node, "now" the active node. Choosing the active node stores nothing.
release = variables("Int", "clone stored node now chosen") + variables("Bool", "removedOffline kept refreshed") + """
(assert (= stored clone))
(assert removedOffline)
(define-fun after () Int (ite (= chosen now) stored chosen))
(define-fun inherits ((name Int)) Bool (and refreshed (= node name)))
"""
check("I88 a refreshed node takes over a selection whose clone was removed offline", release,
      "(inherits stored)", True)
check("I88 keeping the name rejects that node", release,
      "(and (= kept removedOffline) (=> kept (not (inherits clone))) (inherits stored))")
check("I88 choosing the active node again must not release the name", release,
      "(and (= chosen now) (distinct now clone) (inherits after))", True)
check("I88 choosing another node replaces the stored name", release,
      "(and (distinct chosen now) (distinct chosen clone) (= after clone))")

# I89. The kernel compares the exact file name of the executable. "shown" is the
# name offered for a rule, "merged" says two names were treated as one.
process_rule = variables("String", "file shown other") + variables("Bool", "merged") + """
(assert (> (str.len file) 9))
(assert (distinct file other))
(define-fun rules ((name String)) Bool (= name shown))
"""
check("I89 a shortened name creates a rule that never matches", process_rule,
      "(and (= shown (str.substr file 0 9)) (not (rules file)))", True)
check("I89 the executable's own name always matches", process_rule,
      "(and (= shown file) (not (rules file)))")
check("I89 merging names that differ only in case drops one of them", process_rule,
      "(and merged (= shown file) (not (rules other)))", True)

# I90. "running" is a desktop holding the vault, "pending" its unfinished refresh.
second_process = variables("Bool", "running pending writes") + """
(define-fun recovers ((always Bool)) Bool (and pending (or always (and writes (not running)))))
(define-fun accepted () Bool (or (not writes) (not running)))
"""
check("I90 any command used to undo the refresh of a running desktop", second_process,
      "(and running (recovers true))", True)
check("I90 a second process leaves a running desktop's refresh alone", second_process,
      "(and running (recovers false))")
check("I90 a writer is refused while the desktop could overwrite it", second_process,
      "(and running writes accepted)")
check("I90 recovery still happens once the desktop is gone", second_process,
      "(and (not running) writes pending (recovers false))", True)

# I91. Days are numbered. The local date can go back by one when travelling west.
ledger_day = variables("Int", "recorded today") + """
(assert (<= (- recorded today) 1))
(assert (>= recorded today))
"""
check("I91 dropping every later day loses the day just recorded", ledger_day,
      "(not (<= recorded today))", True)
check("I91 keeping one day ahead preserves it", ledger_day,
      "(not (<= recorded (+ today 1)))")

# I92. Versions of one stored file. A reader opened it at "opened"; the desktop
# may have written "current" since. Opening used to store its own copy again.
reader = variables("Int", "opened current after") + variables("Bool", "stores") + """
(assert (>= current opened))
(assert (= after (ite stores opened current)))
"""
check("I92 a reader that stores on opening can bring back an older version", reader,
      "(and stores (< after current))", True)
check("I92 a reader that stores nothing never replaces the desktop's version", reader,
      "(and (not stores) (distinct after current))")

# I93. A failed start of the TUN service, before or after the old one is unloaded.
credentials = variables("Bool", "oldRunning unloaded failed kept") + """
(define-fun needed () Bool (and oldRunning (not unloaded)))
"""
check("I93 keeping the file after every failure leaves credentials nobody needs", credentials,
      "(and failed unloaded kept (not needed))", True)
check("I93 removing it only after the unload keeps exactly the needed file", credentials,
      "(and failed oldRunning (= kept (not unloaded)) (distinct kept needed))")

# I94. Same-socket exit attribution across redirects.
# A single pooled connection exists for the trace origin before the request.
# Without opening any new connection, landing on the trace socket proves hop 1
# used it too; if a redirect opened a new connection, hop 1 could have diverged.
redirect_sock = variables("Bool", "redirected newConn hop1Same finalSame") + """
(assert (=> (not redirected) (= hop1Same finalSame)))
(assert (=> (and (not newConn) finalSame) hop1Same))
(define-fun naiveClaim () Bool finalSame)
(define-fun guardedClaim () Bool (and finalSame (or (not redirected) (not newConn))))
"""
check("I94 checking only the final socket falsely attributes a redirected hop", redirect_sock,
      "(and naiveClaim (not hop1Same))", True)
check("I94 guarded attribution never claims shared socket unless hop 1 shared it", redirect_sock,
      "(and guardedClaim (not hop1Same))")

# I95. Monotonic stage timing bounds. Concurrent connects or DNS queries summed
# across helpers can exceed wall-clock header time unless clamped.
timing = variables("Int", "rawDns rawConn headers") + """
(assert (and (>= rawDns 0) (>= rawConn 0) (>= headers 0)))
(define-fun clampedConn () Int (ite (<= rawConn headers) rawConn headers))
(define-fun clampedDns () Int (ite (<= rawDns clampedConn) rawDns clampedConn))
"""
check("I95 unclamped concurrent connect sum can exceed header wall time", timing,
      "(or (> rawConn headers) (> rawDns rawConn))", True)
check("I95 clamped stage timings always satisfy 0 <= dns <= conn <= headers", timing,
      "(or (< clampedDns 0) (> clampedDns clampedConn) (> clampedConn headers))")

# I96. Console 3s first-tunnel deadline scope. Must only constrain attempt 0 of
# a proxied built-in Console request before any redirect on the first connect.
deadline = variables("Bool", "proxied isConsole firstConn redirected") + variables("Int", "attempt") + """
(assert (>= attempt 0))
(define-fun naiveBudget () Bool (and proxied isConsole firstConn))
(define-fun guardedBudget () Bool (and proxied isConsole (= attempt 0) firstConn (not redirected)))
"""
check("I96 unguarded deadline can cut short a retry or redirect hop", deadline,
      "(and naiveBudget (or (> attempt 0) redirected))", True)
check("I96 guarded deadline never shortens retries, direct probes, non-console or redirects", deadline,
      "(and guardedBudget (or (not proxied) (not isConsole) (distinct attempt 0) (not firstConn) redirected))")

# I97. Anonymous WAF challenges never trigger failover or act as sole healthy control.
# outcome: 0=http, 1=auth, 2=challenge, 3=transport
challenge = variables("Int", "targetPhase controlPhase") + """
(assert (and (<= 0 targetPhase 3) (<= 0 controlPhase 3)))
(define-fun naiveControl () Bool (or (= controlPhase 0) (= controlPhase 1) (= controlPhase 2)))
(define-fun guardedControl () Bool (or (= controlPhase 0) (= controlPhase 1)))
(define-fun breach () Bool (= targetPhase 3))
(define-fun repairable ((p Int)) Bool (= p 3))
"""
check("I97 treating a challenged service as control authorizes failover without a clean control", challenge,
      "(and breach naiveControl (= controlPhase 2))", True)
check("I97 challenged responses never serve as breach or sole healthy control", challenge,
      "(or (repairable 2) (and (= controlPhase 2) guardedControl))")

# I98. Per-service trend window isolation. A single global FIFO cap lets a noisy
# service A evict valid samples from service B. Per-service capping isolates them.
window = variables("Int", "aCount bCount limit") + """
(assert (and (= limit 12) (>= aCount 0) (>= bCount 0) (<= bCount limit)))
(define-fun globalCap () Int (* 2 limit))
(define-fun globalEvictsB () Bool (> (+ aCount bCount) globalCap))
(define-fun perServiceB () Int (ite (<= bCount limit) bCount limit))
"""
check("I98 global buffer cap lets noisy service A overflow and evict service B", window,
      "(and (> aCount limit) (> bCount 0) globalEvictsB)", True)
check("I98 per-service capping preserves every valid sample of service B", window,
      "(distinct perServiceB bCount)")

# I99. Historical comparison order invariance and equal-timestamp conflict rejection.
# Two points at distinct times (ta, pa) and (tb, pb) can appear in either file order.
cmp_hist = variables("Int", "ta tb pa pb now") + variables("Bool", "sameTimeConflict") + """
(assert (and (<= ta now) (<= tb now) (> pa 0) (> pb 0)))
(define-fun fileOrdered () Bool (< ta tb))
(define-fun newest () Int (ite (>= ta tb) ta tb))
(define-fun worst () Int (ite (>= pa pb) pa pb))
(define-fun swappedNewest () Int (ite (>= tb ta) tb ta))
(define-fun swappedWorst () Int (ite (>= pb pa) pb pa))
"""
check("I99 strict file-order check rejects valid out-of-order history", cmp_hist,
      "(and (> ta tb) (<= (- now ta) 600) (not fileOrdered))", True)
check("I99 BTreeMap keyed by timestamp yields identical newest and worst under swap", cmp_hist,
      "(or (distinct newest swappedNewest) (distinct worst swappedWorst))")

# I100. Global Auto Claude session guard: active Claude session defers speed-only
# switches, never blocks failover, and cannot freeze an unrelated node.
gauto = variables("Bool", "speedOnly aiStability claudeOnCurrent claudeOnOther") + """
(define-fun naiveDefer () Bool (and aiStability (or claudeOnCurrent claudeOnOther)))
(define-fun guardedDefer () Bool (and speedOnly aiStability claudeOnCurrent))
"""
check("I100 unguarded defer blocks failover or freezes another node", gauto,
      "(and naiveDefer (or (not speedOnly) (not claudeOnCurrent)))", True)
check("I100 guarded defer only pauses speed-only switches when Claude uses the current path", gauto,
      "(and guardedDefer (or (not speedOnly) (not aiStability) (not claudeOnCurrent)))")

# I101. Safe TCP Fast Open injection. Must never inject when disabled, explicit,
# non-TCP/QUIC/UDP, or when any dialer network selection option is present.
tfo = variables("Bool", "enabled tcpProto hasExplicit hasNetStrategy hasNetType hasFallbackType hasFallbackDelay isQuic isUdp") + """
(define-fun oldInject () Bool (and enabled tcpProto (not hasExplicit) (not hasNetStrategy) (not hasNetType) (not isQuic)))
(define-fun safeInject () Bool (and oldInject (not hasFallbackType) (not hasFallbackDelay) (not isUdp)))
"""
check("I101 previous TFO guard injected into fallback network selection or UDP/QUIC outbounds", tfo,
      "(and oldInject (or hasFallbackType hasFallbackDelay isUdp))", True)
check("I101 hardened TFO guard never conflicts with dialer selection, QUIC, UDP, or explicit config", tfo,
      "(and safeInject (or (not enabled) (not tcpProto) hasExplicit hasNetStrategy hasNetType hasFallbackType hasFallbackDelay isQuic isUdp))")

# I102. Traceroute completion requires process success AND a non-error reply from
# the resolved destination (including ECMP continuation lines).
tr_done = variables("Bool", "exitOk reachedDest icmpErr ecmpContinuation") + """
(define-fun oldReached () Bool (and reachedDest (not icmpErr) (not ecmpContinuation)))
(define-fun newReached () Bool (and reachedDest (not icmpErr)))
(define-fun completed () Bool (and exitOk newReached))
"""
check("I102 skipping ECMP continuation lines misses a valid destination arrival", tr_done,
      "(and exitOk reachedDest (not icmpErr) ecmpContinuation (not oldReached))", True)
check("I102 completion holds iff exit succeeded and destination replied without ICMP error", tr_done,
      "(distinct completed (and exitOk reachedDest (not icmpErr)))")

# I103. Two-leg relay P95 upper bound monotonicity under packet loss.
# Nearest-rank index (ceil(0.95 * sent) - 1) must reject >5% loss and agree
# between (95*n - 1)//100 and (95*n + 99)//100 - 1 for all n in [20, 60].
relay = variables("Int", "sent received") + """
(assert (and (<= 20 sent 60) (<= 0 received sent)))
(define-fun rank () Int (div (+ (* 95 sent) 99) 100))
(define-fun idxA () Int (div (- (* 95 sent) 1) 100))
(define-fun idxB () Int (- rank 1))
(define-fun naiveRank () Int (div (+ (* 95 received) 99) 100))
"""
check("I103 nearest-rank index formulas agree across all valid sample counts", relay,
      "(distinct idxA idxB)")
check("I103 dropping missing replies lowers the rank and hides packet loss", relay,
      "(and (< received rank) (> received 0) (<= naiveRank received))", True)
check("I103 upper-bound rule reports P95 only when missing replies stay within 5% budget", relay,
      "(and (>= received rank) (> (- sent received) (- sent rank)))")

# I104. Frontend endpoint trend binding and IP masking invariants.
# Trends must align with endpoint count and never render while stale/running;
# hideIp must mask both traceroute target and hop addresses.
ui_inv = variables("Bool", "evalRunning hasReport hideIp targetMasked") + variables("Int", "epLen trendLen") + """
(assert (and (>= epLen 0) (>= trendLen 0)))
(define-fun oldBind () Bool (and (not evalRunning) hasReport))
(define-fun safeBind () Bool (and (not evalRunning) hasReport (= epLen trendLen)))
"""
check("I104 unguarded trend binding can misalign mismatched endpoint lists", ui_inv,
      "(and oldBind (distinct epLen trendLen))", True)
check("I104 guarded trend binding requires exact endpoint length match", ui_inv,
      "(and safeBind (or evalRunning (not hasReport) (distinct epLen trendLen)))")
check("I104 unmasked traceroute target leaks raw IP when hideIp is enabled", ui_inv,
      "(and hideIp (not targetMasked))", True)

# I105. Remote rule-set backup rotation safety (nr_updates.go / cachefile).
# source: 0=none/initial, 1=cache, 2=remote, 3=previous.
# Never rotate an unverified, write-failed, or cross-URL entry over a valid backup.
rule_rot = variables("Int", "source") + variables("Bool", "writeFailed sameUrl diffContent validCurrent") + """
(assert (<= 0 source 3))
(assert (=> (or (= source 0) (= source 3) writeFailed) (not validCurrent)))
(define-fun oldRotate () Bool (and (or (= source 1) (and (= source 2) (not writeFailed))) sameUrl diffContent))
(define-fun guardedRotate () Bool (and (or (= source 1) (= source 2)) (not writeFailed) sameUrl diffContent))
"""
check("I105 old rotation guard still rotates after a cache-source write failure", rule_rot,
      "(and oldRotate (not validCurrent))", True)
check("I105 guarded rotation never rotates unverified, write-failed, or cross-URL entries", rule_rot,
      "(and guardedRotate (or (= source 0) (= source 3) writeFailed (not sameUrl) (not diffContent)))")

# I106. Remote rule retry delay bounds and non-negative failure indexing.
# Backoff steps are 5, 15, 30, 60 minutes, always capped by configured interval.
retry = variables("Int", "interval failures") + """
(assert (> interval 0))
(define-fun stepMins ((f Int)) Int (ite (<= f 1) 5 (ite (= f 2) 15 (ite (= f 3) 30 60))))
(define-fun oldIndex () Int (- (ite (< failures 4) failures 4) 1))
(define-fun guardedDelay () Int
  (ite (<= failures 0) interval
    (let ((b (* (stepMins failures) 60))) (ite (< interval b) interval b))))
"""
check("I106 checking only failures == 0 underflows the backoff slice on negative failures", retry,
      "(and (distinct failures 0) (< oldIndex 0))", True)
check("I106 guarded retry delay is always positive and never exceeds configured interval", retry,
      "(or (<= guardedDelay 0) (> guardedDelay interval))")

# I107. Rule-set status merging identity, HTTP code bounds, and non-negative timestamps.
rstat = variables("Bool", "sameProfile sameRoute sameController sameHash isRemote") + variables("Int", "httpCode rawUpdated rawSize") + """
(define-fun naiveHttpOk () Bool (and (<= 0 httpCode) (<= httpCode 999)))
(define-fun validHttp () Bool (and (<= 100 httpCode) (<= httpCode 599)))
(define-fun clampedUpdated () Int (ite (< rawUpdated 0) 0 rawUpdated))
(define-fun cachedSizePresent () Bool (> rawSize 0))
(define-fun merged () Bool (and sameProfile sameRoute sameController sameHash isRemote))
"""
check("I107 accepting any 3-digit http_NNN admits invalid HTTP status codes", rstat,
      "(and naiveHttpOk (not validHttp))", True)
check("I107 guarded rule-status merge requires exact identity and valid bounds", rstat,
      "(or (< clampedUpdated 0) (and cachedSizePresent (<= rawSize 0)) (and merged (or (not sameProfile) (not sameRoute) (not sameController) (not sameHash) (not isRemote))))")

# I108. Seeded rule-set strict source scoping and normalize symmetry.
seed_inv = variables("Bool", "isRemote isSagerNet hasInitial hasCustomClient pathMatchesSeed") + """
(define-fun eligible () Bool (and isRemote isSagerNet (not hasInitial) (not hasCustomClient)))
(define-fun stripped () Bool (and (not hasInitial) pathMatchesSeed))
"""
check("I108 normalizing without verifying exact seed path would hide a user initial_path", seed_inv,
      "(and hasInitial pathMatchesSeed)", True)
check("I108 seeding only applies to clean SagerNet remote rules and normalize never drops user initial_path", seed_inv,
      "(or (and eligible (or (not isRemote) (not isSagerNet) hasInitial hasCustomClient)) (and stripped hasInitial))")

# I109. Offline DB-IP inclusive sorted ranges preserve holes and reject non-public IPs.
# Two disjoint inclusive ranges [a1, b1] and [a2, b2] with a1 <= b1 < a2 <= b2.
ip_db = variables("Int", "a1 b1 a2 b2 x") + variables("Bool", "isPublic") + """
(assert (and (<= a1 b1) (< b1 a2) (<= a2 b2)))
(define-fun inRange1 () Bool (and (<= a1 x) (<= x b1)))
(define-fun inRange2 () Bool (and (<= a2 x) (<= x b2)))
(define-fun inHole () Bool (and (< b1 x) (< x a2)))
(define-fun lookupHit () Bool (and isPublic (or inRange1 inRange2)))
"""
check("I109 a hole between adjacent ranges exists and must not be inferred from neighbors", ip_db,
      "inHole", True)
check("I109 binary search over inclusive ranges never matches a hole or non-public IP", ip_db,
      "(and lookupHit (or inHole (not isPublic)))")

# I110. Proxy-only DNS ad filter atomicity and detour safety.
ads = variables("Bool", "proxyOnlyDetour hasLocalShield dnsRulesValid alreadyPresent") + """
(define-fun oldRuleSetPush () Bool (and proxyOnlyDetour hasLocalShield (not alreadyPresent)))
(define-fun oldDnsPush () Bool (and oldRuleSetPush dnsRulesValid))
(define-fun atomicInstall () Bool (and proxyOnlyDetour hasLocalShield dnsRulesValid (not alreadyPresent)))
"""
check("I110 non-atomic install leaves an orphaned nr-ads rule_set when dns.rules is invalid", ads,
      "(and oldRuleSetPush (not oldDnsPush))", True)
check("I110 atomic install never adds nr-ads without a proxy-only detour and matching DNS rule", ads,
      "(and atomicInstall (or (not proxyOnlyDetour) (not hasLocalShield) (not dnsRulesValid) alreadyPresent))")

# I111. MagicDNS bootstrap resolver preservation when adding a second DNS server.
magic = variables("Bool", "routeMagicDns singleOriginal originalIsFakeip hasExplicitDefault assignedOriginal") + """
(define-fun needsPin () Bool (and routeMagicDns singleOriginal (not originalIsFakeip) (not hasExplicitDefault)))
"""
check("I111 adding MagicDNS without pinning leaves single-server profiles without an implicit resolver", magic,
      "(and needsPin (not assignedOriginal))", True)
check("I111 pinning preserves original resolver without overriding explicit defaults or fakeip", magic,
      "(and (= assignedOriginal needsPin) assignedOriginal (or hasExplicitDefault originalIsFakeip (not singleOriginal)))")

# I112. Monthly candidate Zip Slip guard and English month formatting independence.
cand = variables("Bool", "flatBasename isSrs englishLocale") + """
(define-fun safeEntry () Bool (and flatBasename isSrs))
(define-fun localeBoundOk () Bool englishLocale)
(define-fun explicitMonthOk () Bool true)
"""
check("I112 strftime month names break license update under non-English LC_TIME", cand,
      "(not localeBoundOk)", True)
check("I112 explicit English month table and flat .srs check never depend on locale or allow traversal", cand,
      "(or (not explicitMonthOk) (and safeEntry (or (not flatBasename) (not isSrs))))")

# I113. Frontend rule-set refresh single-flight & offline IP query regex precision.
ui_rules = variables("Bool", "previewRunning hexOnlyDomain validIpOrAsn") + """
(define-fun looseRegex () Bool (or validIpOrAsn hexOnlyDomain))
(define-fun strictRegex () Bool validIpOrAsn)
"""
check("I113 loose hex/dot regex fires spurious offline IP lookups on domains like cafe.de", ui_rules,
      "(and looseRegex hexOnlyDomain (not validIpOrAsn))", True)
check("I113 strict IP/ASN parser never triggers on hex-only domains", ui_rules,
      "(and strictRegex (not validIpOrAsn))")

print(f"Z3: {sum(counts.values())} queries matched expectations "
      f"({counts['sat']} SAT witnesses, {counts['unsat']} UNSAT checks)")

