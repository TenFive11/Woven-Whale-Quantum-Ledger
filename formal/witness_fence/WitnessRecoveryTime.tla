------------------------- MODULE WitnessRecoveryTime -------------------------
(*
 * O5.1 promotion gate (owner, 2026-11-27): NO CONFLICTING STARTS across a witness re-enrolment.
 * Two copies of one signer must never start on different operations at one sequence number,
 * whether or not settle would later stop one of them from signing. A start is recorded when it
 * is decided, before any settle. A targeted model of the one transition the gate is about, with
 * time explicit. Everything not needed for it is fixed.
 *
 * Fixed scenario. One key; R is the backed state at sequence s on every witness. Two operations
 * at s+1: J (copy c1's journalled request) and K (copy c2's). At time 0: A and B hold R, C holds J
 * (C may be the liar instead), D holds R and is down. c1 holds J in its journal and has not
 * started; c2 is a copy of the database at R (a second live copy, the threat) that must pass its
 * own start-up check (three exact answers R) before it sends anything.
 *
 * Paths to a start at s+1 (each records start[c] when decided):
 *  - O5.1 recovery (c1, if RECOVER): Authorise (answers exactly R, R, J, silent under c1's view;
 *    the two R-holders issue challenges stamped with their own clocks; the three answers' generations
 *    are recorded), RECOVER sent to each R-holder (any time later: pauses allowed), the recipient
 *    processes it (challenge unexpired by its own clock, i.e. lc - issued <= TTL, used once; quiet
 *    and unseeded refuse; with RECIPIENT_GEN_CHECK, each answer's generation must be the one the
 *    recipient's roster view holds; then exactly R applies J, exactly J replays, anything else
 *    refuses), RecDone when the J-holder's answer and the receipts make NEED distinct witnesses
 *    whose receipts verify under c1's view. No time bound on RecDone: a copy may pause after the
 *    applies and start later.
 *  - The ordinary path (both copies): a round of ADVANCE exchanges for the copy's own operation;
 *    Backed when three distinct witnesses' receipts from that round verify under the copy's view.
 *    For c1 this stands for its original attest, a change-35 repair or a settle; for c2 it is its
 *    request for K once started.
 *
 * Time. A global clock `now` (Tick, up to TMAX). Each witness has its own clock lc[w], which
 * drifts but stays within SKEW of now; so an interval read on one witness's clock is the real
 * interval within 2*SKEW. Challenge expiry and the quiet period are each read on one witness's
 * clock (in the runner: the quiet period on wall time, time.time(); the oracle's challenge on
 * time.monotonic()). A reply counts only if it is read within the client's exchange deadline of
 * its send. Since the send time is free, a counted exchange is modelled as sent and processed in
 * one step (SendNow), with the deadline folded into the send time; a request processed later
 * (SendLate, then ProcessLate) still changes the witness, but its reply is lost. The sends of one
 * ordinary round may be up to SPREAD apart (a process pause between spawning the exchange threads,
 * plus the exchange deadline: the window of the round's counted applies). Delivery delay, pauses
 * between authorisation, sends, receipt collection and start, and seeding delay are otherwise
 * unbounded; RECOVER sends have no spread bound.
 *
 * Re-enrolment (at most once, of witness X, never the liar): its anchor is lost, its generation
 * becomes 1, it holds nothing (unseeded) and takes no seed, no challenge and no RECOVER until its
 * own clock passes the quiet period. Requests in flight to it are lost and its challenges dropped.
 * Roster views: each witness's peers file (rview[w]) and each copy's pinned endpoints (cview[c])
 * learn X's new generation by their own later step; with ROSTER_ATOMIC every witness's peers file
 * is updated at the re-enrolment (copies still learn later). A reply or answer from X verifies for
 * a copy only if its generation is the one the copy pins. Seeding: a query of every other witness
 * (all must answer one state S, liar anything) and, any time later, the seed applied.
 *
 * Faults: one liar (any answer, any receipt, no state), or none. D is down at the start and may
 * come up. Any answer may fail to arrive in time, so any witness may be silent to any start-up or
 * authorisation query (a down witness is one case of it). A request may wait in flight for ever,
 * which stands for loss and for any delay.
 * Reductions (they only remove behaviours that cannot matter to the properties): C never holds
 * R, so only B's and D's peers files have a step of their own (X's is updated at its re-enrolment);
 * the recipients' peers files (rview) are read only by RECOVER, so their steps are left out when
 * RECOVER is FALSE; only c1 sends requests that are processed after the deadline (LATE; a late request of c2's can
 * only move a witness to K, which takes it out of J's recovery); the history variables tApply and
 * tStart are left out of the state's identity (VIEW) where no property reads them.
 *
 * Properties:
 *  - NoConflictingStartsRec: if c1 started on J through the recovery, c2 never started on K by
 *    any path. The O5.1 gate.
 *  - NoConflictingStarts: no two starts on different operations by any paths (includes the
 *    ordinary path against itself: change 36's own property under these timing assumptions).
 *  - Reachability, each expected to be violated: NeverRecovers, NeverRecoversAfterReenrolment,
 *    NeverStartsLongAfterApply, NeverBacksK.
 *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS X, Liar, QUIET, TTL, SKEW, SPREAD, TMAX, NEED, MAX_REC, MAX_ADV1, MAX_ADV2,
          RECOVER, RECIPIENT_GEN_CHECK, ROSTER_ATOMIC, ALLOW_REENROL, LATE

W      == {"A", "B", "C", "D"}
Copies == {"c1", "c2"}
R == "R"
J == "J"
K == "K"
Unseeded == "unseeded"
None == "none"
Op == [c \in Copies |-> IF c = "c1" THEN J ELSE K]

ASSUME /\ X \in W /\ Liar \in W \cup {None} /\ X # Liar
       /\ QUIET \in Nat /\ TTL \in Nat /\ SKEW \in Nat /\ SPREAD \in Nat /\ TMAX \in Nat
       /\ NEED \in 1..4 /\ MAX_REC \in Nat /\ MAX_ADV1 \in Nat /\ MAX_ADV2 \in Nat
       /\ RECOVER \in BOOLEAN /\ RECIPIENT_GEN_CHECK \in BOOLEAN /\ ROSTER_ATOMIC \in BOOLEAN
       /\ ALLOW_REENROL \in BOOLEAN /\ LATE \subseteq Copies

NoRound == [id |-> 0, k |-> "none", t0 |-> 0, rw |-> {}, jw |-> None, gens |-> [w \in W |-> -1], sent |-> {}]

VARIABLES now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq,
          ex, rep, rnd, nrec, nadv, run2, start, via, tApply, tStart
vars == <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq,
          ex, rep, rnd, nrec, nadv, run2, start, via, tApply, tStart>>

Init ==
  /\ now = 0
  /\ lc = [w \in W |-> 0]
  /\ st = [w \in W |-> IF w = "C" THEN J ELSE R]
  /\ gen = [w \in W |-> 0]
  /\ down = {"D"}
  /\ reenrolled = FALSE
  /\ quietUntil = 0
  /\ rview = [w \in W |-> FALSE]          \* this witness's peers file knows X's new generation
  /\ cview = [c \in Copies |-> FALSE]     \* this copy pins X's new generation
  /\ chal = [w \in W |-> [c |-> None, id |-> 0, t |-> 0]]
  /\ seedq = None
  /\ ex = {}
  /\ rep = {}
  /\ rnd = [c \in Copies |-> NoRound]
  /\ nrec = 0
  /\ nadv = [c \in Copies |-> 0]
  /\ run2 = FALSE
  /\ start = [c \in Copies |-> None]
  /\ via = [c \in Copies |-> None]
  /\ tApply = -1                          \* when the last recovery apply for c1 succeeded
  /\ tStart = -1

\* ---- answers ------------------------------------------------------------------------------
\* What witness w can answer copy c now, as c verifies it (a liar: any state).
Verifies(g, isNewView) == (g = 1) = isNewView
Valid(c, w) == w # X \/ Verifies(gen[X], cview[c])
Ans(c, w) ==
  IF w \in down \/ ~Valid(c, w) THEN {None}
  ELSE IF w = Liar THEN {R, J, K, None}
  ELSE IF st[w] = Unseeded THEN {None}
  ELSE {st[w], None}                       \* an answer that does not arrive in time is silence
Holders(a, v) == {w \in W : a[w] = v}

\* ---- time ----------------------------------------------------------------------------------
Tick ==
  /\ now < TMAX
  /\ now' = now + 1
  /\ \E d \in [W -> {0, 1, 2}] :
       /\ lc' = [w \in W |-> lc[w] + d[w]]
       /\ \A w \in W : lc'[w] - now' <= SKEW /\ now' - lc'[w] <= SKEW
  /\ UNCHANGED <<st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec,
                 nadv, run2, start, via, tApply, tStart>>

Quiet(w) == reenrolled /\ w = X /\ lc[w] < quietUntil

\* ---- O5.1 recovery (c1) ---------------------------------------------------------------------
Authorise ==
  /\ RECOVER /\ start["c1"] = None /\ nrec < MAX_REC
  /\ \E a \in [W -> {R, J, K, None}] :
       /\ \A w \in W : a[w] \in Ans("c1", w)
       /\ Cardinality(Holders(a, R)) = 2 /\ Cardinality(Holders(a, J)) = 1 /\ Cardinality(Holders(a, None)) = 1
       /\ \A w \in Holders(a, R) : w # Liar => ~Quiet(w)        \* RECOVER_CHALLENGE refused in the quiet period
       /\ LET rw == Holders(a, R)
              jw == CHOOSE w \in W : a[w] = J
              id == nrec + 1
          IN /\ nrec' = id
             /\ chal' = [w \in W |-> IF w \in rw /\ w # Liar THEN [c |-> "c1", id |-> id, t |-> lc[w]] ELSE chal[w]]
             /\ rnd' = [rnd EXCEPT !["c1"] = [id |-> id, k |-> "REC", t0 |-> now, rw |-> rw, jw |-> jw,
                                               gens |-> [w \in W |-> IF w \in rw \cup {jw} THEN gen[w] ELSE -1],
                                               sent |-> {}]]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, seedq, ex, rep, nadv, run2,
                 start, via, tApply, tStart>>

\* Whether recipient w accepts the authorisation's generations (its peers file's view of X).
GensOK(w, gens) == ~RECIPIENT_GEN_CHECK \/ (\A y \in W : gens[y] # -1 /\ y = X => Verifies(gens[y], rview[w]))

RecOutcome(e, w) ==      \* "apply", "replay" or "refuse" for RECOVER exchange e at honest witness w
  LET r == rnd[e.c] IN
  IF ~(chal[w].c = e.c /\ chal[w].id = e.id /\ lc[w] - chal[w].t <= TTL) THEN "refuse"
  ELSE IF Quiet(w) \/ st[w] = Unseeded THEN "refuse"
  ELSE IF ~(r.id = e.id /\ GensOK(w, r.gens)) THEN "refuse"
  ELSE IF st[w] = R THEN "apply"
  ELSE IF st[w] = J THEN "replay"
  ELSE "refuse"

AdvOutcome(e, w) ==
  IF st[w] = Unseeded THEN "refuse"
  ELSE IF st[w] = R THEN "apply"
  ELSE IF st[w] = Op[e.c] THEN "replay"
  ELSE "refuse"

Outcome(e) == IF e.w = Liar THEN "replay" ELSE IF e.k = "REC" THEN RecOutcome(e, e.w) ELSE AdvOutcome(e, e.w)
NewVal(e) == IF e.k = "REC" THEN J ELSE Op[e.c]
StAfter(e) == IF Outcome(e) = "apply" /\ e.w # Liar THEN [st EXCEPT ![e.w] = NewVal(e)] ELSE st
ChalAfter(e) == IF e.k = "REC" /\ e.w # Liar /\ chal[e.w].c = e.c /\ chal[e.w].id = e.id
                THEN [chal EXCEPT ![e.w] = [c |-> None, id |-> 0, t |-> 0]] ELSE chal

\* A request copy c may send now to witness w in its current round.
CanSend(c, w) ==
  /\ start[c] = None /\ w \notin rnd[c].sent /\ w \notin down
  /\ \/ rnd[c].k = "REC" /\ w \in rnd[c].rw
     \/ rnd[c].k = "ADV" /\ now - rnd[c].t0 <= SPREAD
Req(c, w) == [c |-> c, id |-> rnd[c].id, k |-> rnd[c].k, w |-> w, ts |-> now]

\* Sent and processed within the exchange deadline: the reply counts.
SendNow(c, w) ==
  /\ CanSend(c, w)
  /\ LET e == Req(c, w) IN
       /\ st' = StAfter(e)
       /\ chal' = ChalAfter(e)
       /\ rep' = IF Outcome(e) \in {"apply", "replay"}
                 THEN rep \cup {[c |-> c, id |-> e.id, k |-> e.k, w |-> w, g |-> gen[w]]} ELSE rep
       /\ tApply' = IF Outcome(e) \in {"apply", "replay"} /\ e.k = "REC" THEN now ELSE tApply
  /\ rnd' = [rnd EXCEPT ![c].sent = @ \cup {w}]
  /\ UNCHANGED <<now, lc, gen, down, reenrolled, quietUntil, rview, cview, seedq, ex, nrec, nadv, run2, start,
                 via, tStart>>

\* Sent, but processed after the deadline (or never): it may still change the witness.
SendLate(c, w) ==
  /\ CanSend(c, w) /\ c \in LATE
  /\ ex' = ex \cup {Req(c, w)}
  /\ rnd' = [rnd EXCEPT ![c].sent = @ \cup {w}]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, rep, nrec, nadv, run2,
                 start, via, tApply, tStart>>

ProcessLate(e) ==
  /\ e \in ex /\ e.w \notin down
  /\ ex' = ex \ {e}
  /\ st' = StAfter(e)
  /\ chal' = ChalAfter(e)
  /\ UNCHANGED <<now, lc, gen, down, reenrolled, quietUntil, rview, cview, seedq, rep, rnd, nrec, nadv, run2, start,
                 via, tApply, tStart>>

Counted(c, k) == {r.w : r \in {q \in rep : q.c = c /\ q.id = rnd[c].id /\ q.k = k /\ (q.w # X \/ Verifies(q.g, cview[c]))}}

RecDone ==
  /\ rnd["c1"].k = "REC" /\ start["c1"] = None
  /\ Cardinality({rnd["c1"].jw} \cup (Counted("c1", "REC") \cap rnd["c1"].rw)) >= NEED
  /\ start' = [start EXCEPT !["c1"] = J]
  /\ via' = [via EXCEPT !["c1"] = "rec"]
  /\ tStart' = now
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec,
                 nadv, run2, tApply>>

\* ---- the ordinary path -------------------------------------------------------------------
Running(c) == IF c = "c1" THEN TRUE ELSE run2
MaxAdv(c) == IF c = "c1" THEN MAX_ADV1 ELSE MAX_ADV2

StartAdv(c) ==
  /\ Running(c) /\ start[c] = None /\ nadv[c] < MaxAdv(c)
  /\ nadv' = [nadv EXCEPT ![c] = @ + 1]
  /\ rnd' = [rnd EXCEPT ![c] = [id |-> 100 + nadv[c] + 1, k |-> "ADV", t0 |-> now, rw |-> W, jw |-> None,
                                  gens |-> [w \in W |-> -1], sent |-> {}]]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, nrec, run2,
                 start, via, tApply, tStart>>

Backed(c) ==
  /\ rnd[c].k = "ADV" /\ start[c] = None /\ Cardinality(Counted(c, "ADV")) >= 3
  /\ start' = [start EXCEPT ![c] = Op[c]]
  /\ via' = [via EXCEPT ![c] = "adv"]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec,
                 nadv, run2, tApply, tStart>>

\* c2's start-up check at R: three witnesses answer exactly R under its view.
Start2 ==
  /\ ~run2
  /\ \E a \in [W -> {R, J, K, None}] : (\A w \in W : a[w] \in Ans("c2", w)) /\ Cardinality(Holders(a, R)) >= 3
  /\ run2' = TRUE
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec,
                 nadv, start, via, tApply, tStart>>

\* ---- re-enrolment, roster views, seeding -------------------------------------------------
Reenrol ==
  /\ ALLOW_REENROL /\ ~reenrolled /\ X \notin down
  /\ reenrolled' = TRUE
  /\ gen' = [gen EXCEPT ![X] = 1]
  /\ st' = [st EXCEPT ![X] = Unseeded]
  /\ quietUntil' = lc[X] + QUIET
  /\ chal' = [chal EXCEPT ![X] = [c |-> None, id |-> 0, t |-> 0]]
  /\ ex' = {e \in ex : e.w # X}
  /\ rview' = IF ROSTER_ATOMIC THEN [w \in W |-> TRUE] ELSE [rview EXCEPT ![X] = TRUE]
  /\ UNCHANGED <<now, lc, down, cview, seedq, rep, rnd, nrec, nadv, run2, start, via, tApply, tStart>>

RosterW(w) ==
  /\ reenrolled /\ ~rview[w] /\ rview' = [rview EXCEPT ![w] = TRUE]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, cview, chal, seedq, ex, rep, rnd, nrec, nadv, run2,
                 start, via, tApply, tStart>>

RosterC(c) ==
  /\ reenrolled /\ ~cview[c] /\ cview' = [cview EXCEPT ![c] = TRUE]
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, chal, seedq, ex, rep, rnd, nrec, nadv, run2,
                 start, via, tApply, tStart>>

SeedQuery ==
  /\ reenrolled /\ st[X] = Unseeded /\ seedq = None /\ ~Quiet(X)
  /\ \E s \in {R, J, K} :
       /\ \A y \in W \ {X} : y \notin down /\ (y = Liar \/ st[y] = s)
       /\ seedq' = s
  /\ UNCHANGED <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, ex, rep, rnd, nrec, nadv, run2,
                 start, via, tApply, tStart>>

SeedApply ==
  /\ seedq # None /\ st[X] = Unseeded
  /\ st' = [st EXCEPT ![X] = seedq]
  /\ seedq' = None
  /\ UNCHANGED <<now, lc, gen, down, reenrolled, quietUntil, rview, cview, chal, ex, rep, rnd, nrec, nadv, run2,
                 start, via, tApply, tStart>>

Up(w) ==
  /\ w \in down /\ down' = down \ {w}
  /\ UNCHANGED <<now, lc, st, gen, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec, nadv, run2,
                 start, via, tApply, tStart>>

Next ==
  \/ Tick \/ Authorise \/ RecDone \/ Start2 \/ Reenrol \/ SeedQuery \/ SeedApply
  \/ \E e \in ex : ProcessLate(e)
  \/ \E c \in Copies : StartAdv(c) \/ Backed(c) \/ RosterC(c) \/ (\E w \in W : SendNow(c, w) \/ SendLate(c, w))
  \/ RECOVER /\ \E w \in {"B", "D"} : RosterW(w)
  \/ Up("D")

Spec == Init /\ [][Next]_vars

\* State identity without the history variables (used by the safety configs).
NoHistory == <<now, lc, st, gen, down, reenrolled, quietUntil, rview, cview, chal, seedq, ex, rep, rnd, nrec,
               nadv, run2, start, via>>

\* ---- properties ----------------------------------------------------------------------------
ConflictingStart == start["c1"] # None /\ start["c2"] # None /\ start["c1"] # start["c2"]
NoConflictingStartsRec == ~(ConflictingStart /\ via["c1"] = "rec")
NoConflictingStarts == ~ConflictingStart

\* Reachability: each must be violated.
NeverRecovers == via["c1"] # "rec"
NeverRecoversAfterReenrolment == ~(via["c1"] = "rec" /\ reenrolled /\ st[X] # Unseeded)
NeverStartsLongAfterApply == ~(via["c1"] = "rec" /\ tStart >= tApply + 2)
NeverBacksK == start["c2"] # K
=============================================================================
