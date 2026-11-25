---------------------------- MODULE WitnessFence ----------------------------
(*
 * The P5 witness fence (verification/run_p5_multiheight_testnet.py, changes 17 to 32) as a
 * model, for open item O1 of docs/research/woven-maths-current.md (2026-11-25).
 *
 * One validator key. Four witnesses hold a watermark for it; every signing operation needs
 * receipts from T = 3 of them. Two signer copies of the key: c1, live from the start, and c2,
 * which may appear as a CLONE of c1's database (a stale copy, or a second live copy at the same
 * state) or as a FRESH empty database that must register. Both copies may crash and restart.
 *
 * Abstractions (each stated, each on the adversary's side unless said otherwise):
 *  - An operation is (seq, digest). Heights, rounds and lock fields are folded into seq and
 *    digest: the witness rule compares (height, seq) and then the whole tuple, which is what
 *    the (s, d) comparison below does for one height.
 *  - Messages are delivered in any order, any number of times later (Resend), or never.
 *    Witness requests within one witness incarnation may arrive late; a witness that loses its
 *    database or is restored loses the requests still in flight to it (its connections die with
 *    the process), which is the one restriction on delay.
 *  - Liars answer every query as holding whatever the copy asks about and give a receipt for
 *    every request, storing nothing. Wipers lose their database (Nothing). Restorers are put
 *    back to any value any witness ever held, of a sequence number not above their own: a
 *    superset of "an older state it once held".
 *  - The start-up check (verify_continuity) and its replay are one atomic step, reading every
 *    witness; nobody is silent (silence only makes a start-up undecided, never a start).
 *  - Registration is split as in the code: the query (RegQuery) and the sending of the seq-0
 *    request (RegSend) are separate steps, so faults can fall between them.
 *
 * Properties: one operation per sequence number across both copies (NoConflict). A stale copy
 * that starts and signs its next operation breaks it, so it also covers "no stale copy signs".
 * Since change 35 the model also keeps every receipt ever given (acc), apart from what a copy
 * records: an operation is backed once three witnesses gave a receipt for it, whether or not a
 * copy then recorded it or crashed first. NoConflictBacked: no two operations at one sequence
 * number are both backed. SignedBacked: every signed operation is backed.
 *
 * SINGLE_LIVE: the second copy may start only after the first has stopped for good (a restore
 * of the validator from a backup); otherwise both may run at once (an operator's error).
 * CLONE_MIN_SEQ: the clone is taken once the first copy has recorded at least this many operations
 * (1 leaves out a copy taken at the registration state, whose exact state a stray registration
 * can put back on wiped witnesses).
 * STRAY_REG: a third, fresh database for the key that only registers, query and send apart.
 * ALLOW_CRASH / ALLOW_RESEND: copies may crash and restart / repeat a pending request. Without
 * them a copy's request goes out once (its deliveries may still be late or lost) and only a copy
 * that has not started (the clone) runs the start-up check. SPLIT_OPS: c1 asks for one value
 * only and c2 for the other. These three only remove behaviours: a violation without them is a
 * violation with them; a pass without them is a pass of the reduced model only.
 * Switches: REPLAY_MIN is the number of witnesses that must already hold the copy's state
 * before the replay is sent (0 = change 27 as first written, 2 = change 32); BIND_DIGEST is
 * change 24 (without it a witness answers an equal seq with another digest as a replay).
 * EXACT is change 35 (O1-32B, EXACT_TARGET): the recorded state and the pending request are
 * counted apart, each by exact value; a start needs three holders of one of them; otherwise one
 * of them (the pending request first) that two witnesses hold exactly is sent to the honest
 * witnesses holding an older value, and the start needs three. With EXACT, REPLAY_MIN is unused.
 * Liars count as holders of every target at once: more than one answer can give, so on the
 * adversary's side.
 *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Witnesses, Liars, Wipers, Restorers, Ops, MaxSeq, REPLAY_MIN, BIND_DIGEST, EXACT,
          ALLOW_CLONE, ALLOW_FRESH, SINGLE_LIVE, STRAY_REG, CLONE_MIN_SEQ,
          ALLOW_CRASH, ALLOW_RESEND, SPLIT_OPS

ASSUME /\ Liars \subseteq Witnesses /\ Wipers \subseteq Witnesses /\ Restorers \subseteq Witnesses
       /\ Cardinality(Witnesses) = 4 /\ MaxSeq \in 1..4 /\ REPLAY_MIN \in 0..3
       /\ BIND_DIGEST \in BOOLEAN /\ EXACT \in BOOLEAN /\ ALLOW_CLONE \in BOOLEAN /\ ALLOW_FRESH \in BOOLEAN
       /\ SINGLE_LIVE \in BOOLEAN /\ STRAY_REG \in BOOLEAN /\ CLONE_MIN_SEQ \in 0..MaxSeq
       /\ ALLOW_CRASH \in BOOLEAN /\ ALLOW_RESEND \in BOOLEAN /\ SPLIT_OPS \in BOOLEAN
       /\ (SPLIT_OPS => Cardinality(Ops) = 2)

T       == 3
Copies  == {"c1", "c2"}
Nothing == [s |-> -1, d |-> "none"]        \* a witness with no record for the key
Reg     == [s |-> 0, d |-> "reg"]          \* the bootstrap registration (change 30)
Empty   == [s |-> -2, d |-> "empty"]       \* a copy's database before registration
NoReq   == [s |-> -3, d |-> "noreq"]       \* no pending request
OpVals  == {[s |-> n, d |-> x] : n \in 1..MaxSeq, x \in Ops}
Vals    == OpVals \cup {Reg}
Honest  == Witnesses \ Liars

VARIABLES wm, held, msgs, live, last, pending, rcpt, started, refused, regok, signed, stray, acc
vars == <<wm, held, msgs, live, last, pending, rcpt, started, refused, regok, signed, stray, acc>>

TypeOK ==
  /\ wm \in [Witnesses -> Vals \cup {Nothing}]
  /\ held \subseteq Vals
  /\ msgs \subseteq (Witnesses \X Vals)
  /\ live \in [Copies -> BOOLEAN]
  /\ last \in [Copies -> Vals \cup {Empty}]
  /\ pending \in [Copies -> Vals \cup {NoReq}]
  /\ rcpt \in [Copies -> SUBSET Witnesses]
  /\ started \in [Copies -> BOOLEAN]
  /\ refused \in [Copies -> BOOLEAN]
  /\ regok \in [Copies -> BOOLEAN]
  /\ signed \subseteq OpVals
  /\ stray \in {"idle", "ok", "sent"}
  /\ acc \subseteq (Witnesses \X OpVals)

Init ==
  /\ wm = [w \in Witnesses |-> Reg]                     \* the key was registered on all four
  /\ held = {Reg}
  /\ msgs = {}
  /\ live = [c \in Copies |-> c = "c1"]
  /\ last = [c \in Copies |-> IF c = "c1" THEN Reg ELSE Empty]
  /\ pending = [c \in Copies |-> NoReq]
  /\ rcpt = [c \in Copies |-> {}]
  /\ started = [c \in Copies |-> c = "c1"]
  /\ refused = [c \in Copies |-> FALSE]
  /\ regok = [c \in Copies |-> FALSE]
  /\ signed = {}
  /\ stray = "idle"
  /\ acc = {}

\* Witness storage rule (changes 20 and 24): never go back; an equal seq is a replay only with
\* the same digest (without BIND_DIGEST, any equal seq is answered as a replay).
Accepts(cur, v) ==
  \/ cur = Nothing
  \/ v.s > cur.s
  \/ v.s = cur.s /\ (v.d = cur.d \/ ~BIND_DIGEST)
Stored(cur, v) == IF cur = Nothing \/ v.s > cur.s THEN v ELSE cur

\* ---- a live copy asks for its next operation, and repeats a pending one ------------------
\* SPLIT_OPS: c1 only ever asks for one value and c2 only for the other. A conflict needs the
\* two copies to ask for different operations, so this keeps every conflict and halves the
\* branching; the symmetry over Ops is then not used.
OwnOp(c) == IF c = "c1" THEN CHOOSE x \in Ops : TRUE ELSE CHOOSE x \in Ops : x # (CHOOSE y \in Ops : TRUE)

Request(c, x) ==
  /\ live[c] /\ started[c] /\ pending[c] = NoReq
  /\ SPLIT_OPS => x = OwnOp(c)
  /\ last[c] \in Vals /\ last[c].s < MaxSeq
  /\ LET v == [s |-> last[c].s + 1, d |-> x] IN
       /\ pending' = [pending EXCEPT ![c] = v]
       /\ rcpt' = [rcpt EXCEPT ![c] = {}]
       /\ msgs' = msgs \cup {<<w, v>> : w \in Witnesses}
  /\ UNCHANGED <<stray, acc, wm, held, live, last, started, refused, regok, signed>>

Resend(c) ==
  /\ ALLOW_RESEND
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals
  /\ msgs' = msgs \cup {<<w, pending[c]>> : w \in Witnesses}
  /\ UNCHANGED <<stray, acc, wm, held, live, last, pending, rcpt, started, refused, regok, signed>>

\* ---- a witness takes one request ---------------------------------------------------------
Deliver(w, v) ==
  /\ <<w, v>> \in msgs
  /\ msgs' = msgs \ {<<w, v>>}
  /\ LET ok == w \in Liars \/ Accepts(wm[w], v) IN
       /\ wm' = IF w \in Liars \/ ~ok THEN wm ELSE [wm EXCEPT ![w] = Stored(wm[w], v)]
       /\ held' = IF w \in Liars \/ ~ok THEN held ELSE held \cup {Stored(wm[w], v)}
       /\ rcpt' = [c \in Copies |-> IF ok /\ live[c] /\ pending[c] = v THEN rcpt[c] \cup {w} ELSE rcpt[c]]
       /\ acc' = IF ok /\ v \in OpVals THEN acc \cup {<<w, v>>} ELSE acc
  /\ UNCHANGED <<stray, live, last, pending, started, refused, regok, signed>>

\* ---- three receipts: the copy signs and records (four for a registration) ---------------
Back(c) ==
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals /\ Cardinality(rcpt[c]) >= T
  /\ signed' = signed \cup {pending[c]}
  /\ last' = [last EXCEPT ![c] = pending[c]]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, live, started, refused, regok>>

RegBack(c) ==
  /\ live[c] /\ pending[c] = Reg /\ rcpt[c] = Witnesses
  /\ last' = [last EXCEPT ![c] = Reg]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, live, started, refused, regok, signed>>

\* ---- the second copy appears ------------------------------------------------------------
Clone ==
  /\ ALLOW_CLONE /\ ~live["c2"] /\ last["c2"] = Empty /\ ~refused["c2"] /\ ~regok["c2"]
  /\ last["c1"] \in Vals /\ last["c1"].s >= CLONE_MIN_SEQ
  /\ live' = [live EXCEPT !["c2"] = TRUE]
  /\ last' = [last EXCEPT !["c2"] = last["c1"]]
  /\ pending' = [pending EXCEPT !["c2"] = pending["c1"]]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, rcpt, started, refused, regok, signed>>

Fresh ==
  /\ ALLOW_FRESH /\ ~live["c2"] /\ last["c2"] = Empty /\ ~refused["c2"] /\ ~regok["c2"]
  /\ live' = [live EXCEPT !["c2"] = TRUE]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, last, pending, rcpt, started, refused, regok, signed>>

\* ---- registration of a fresh database (change 30, query first) ---------------------------
RegQuery(c) ==
  /\ live[c] /\ last[c] = Empty /\ ~refused[c] /\ ~regok[c]
  /\ IF \E w \in Honest : wm[w] \notin {Nothing, Reg}
       THEN /\ refused' = [refused EXCEPT ![c] = TRUE] /\ UNCHANGED regok
       ELSE /\ regok' = [regok EXCEPT ![c] = TRUE] /\ UNCHANGED refused
  /\ UNCHANGED <<stray, acc, wm, held, msgs, live, last, pending, rcpt, started, signed>>

RegSend(c) ==
  /\ live[c] /\ last[c] = Empty /\ regok[c]
  /\ pending' = [pending EXCEPT ![c] = Reg]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ regok' = [regok EXCEPT ![c] = FALSE]              \* a retry queries again first
  /\ msgs' = msgs \cup {<<w, Reg>> : w \in Witnesses}
  /\ UNCHANGED <<stray, acc, wm, held, live, last, started, refused, signed>>

\* ---- crash and the start-up check (verify_continuity, changes 23, 25, 27, 32) ------------
Crash(c) ==
  /\ ALLOW_CRASH
  /\ live[c] /\ started[c]
  /\ started' = [started EXCEPT ![c] = FALSE]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, live, last, pending, refused, regok, signed>>

\* Changes 23 to 32: one total for the recorded state and the pending request; the recorded
\* state is replayed to the honest witnesses behind it once REPLAY_MIN witnesses hold either.
StartPooled(c) ==
  LET fits    == {last[c]} \cup (IF pending[c] = NoReq THEN {} ELSE {pending[c]})
      holders == {w \in Witnesses : w \in Liars \/ wm[w] \in fits}
      behind  == {w \in Honest : wm[w] # Nothing /\ wm[w].s < last[c].s}
      same    == Cardinality(holders)
      replay  == same < T /\ same >= REPLAY_MIN /\ behind # {}
      brought == IF replay THEN behind ELSE {}
  IN /\ wm' = [w \in Witnesses |-> IF w \in brought THEN last[c] ELSE wm[w]]
     /\ held' = IF brought = {} THEN held ELSE held \cup {last[c]}
     /\ acc' = IF last[c] \in OpVals THEN acc \cup {<<w, last[c]>> : w \in brought} ELSE acc
     /\ started' = [started EXCEPT ![c] = same + Cardinality(brought) >= T]

\* Change 35 (O1-32B, EXACT_TARGET).
StartExact(c) ==
  LET R       == last[c]
      J       == pending[c]
      hasJ    == J \in OpVals /\ J # R
      Hold(x) == {w \in Witnesses : w \in Liars \/ wm[w] = x}
      Bh(x)   == {w \in Honest : wm[w] # Nothing /\ wm[w].s < x.s}
      Can(x)  == Cardinality(Hold(x)) >= T - 1 /\ Bh(x) # {}
      auth    == Cardinality(Hold(R)) >= T \/ (hasJ /\ Cardinality(Hold(J)) >= T)
      ch      == IF hasJ /\ Can(J) THEN J ELSE IF Can(R) THEN R ELSE NoReq
      brought == IF auth \/ ch = NoReq THEN {} ELSE Bh(ch)
  IN /\ wm' = [w \in Witnesses |-> IF w \in brought THEN ch ELSE wm[w]]
     /\ held' = IF brought = {} THEN held ELSE held \cup {ch}
     /\ acc' = IF ch \in OpVals THEN acc \cup {<<w, ch>> : w \in brought} ELSE acc
     /\ started' = [started EXCEPT ![c] = auth \/ (ch # NoReq /\ Cardinality(Hold(ch)) + Cardinality(brought) >= T)]

StartCheck(c) ==
  /\ live[c] /\ ~started[c] /\ last[c] \in Vals /\ pending[c] # Reg
  /\ (SINGLE_LIVE /\ c = "c2") => ~live["c1"]
  /\ IF EXACT THEN StartExact(c) ELSE StartPooled(c)
  /\ UNCHANGED <<stray, msgs, live, last, pending, rcpt, refused, regok, signed>>

\* ---- SINGLE_LIVE: the second copy replaces the first (a restore of the validator from a backup):
\* it starts only after the first has stopped for good.
Retire ==
  /\ SINGLE_LIVE /\ live["c1"] /\ live["c2"]
  /\ live' = [live EXCEPT !["c1"] = FALSE]
  /\ started' = [started EXCEPT !["c1"] = FALSE]
  /\ UNCHANGED <<stray, acc, wm, held, msgs, last, pending, rcpt, refused, regok, signed>>

\* ---- STRAY_REG: a third, fresh database for the key that only registers (the race of
\* registration_race_probe.py): its query and its send are separate steps.
StrayQuery ==
  /\ STRAY_REG /\ stray = "idle" /\ \A w \in Honest : wm[w] \in {Nothing, Reg}
  /\ stray' = "ok"
  /\ UNCHANGED <<acc, wm, held, msgs, live, last, pending, rcpt, started, refused, regok, signed>>

StraySend ==
  /\ stray = "ok"
  /\ stray' = "sent"
  /\ msgs' = msgs \cup {<<w, Reg>> : w \in Witnesses}
  /\ UNCHANGED <<acc, wm, held, live, last, pending, rcpt, started, refused, regok, signed>>

\* ---- witness faults ------------------------------------------------------------------------
Wipe(w) ==
  /\ w \in Wipers /\ wm[w] # Nothing
  /\ wm' = [wm EXCEPT ![w] = Nothing]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ UNCHANGED <<stray, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

Restore(w, v) ==
  /\ w \in Restorers /\ v \in held /\ v # wm[w]
  /\ wm[w] = Nothing \/ v.s <= wm[w].s
  /\ wm' = [wm EXCEPT ![w] = v]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ UNCHANGED <<stray, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

Next ==
  \/ \E c \in Copies, x \in Ops : Request(c, x)
  \/ \E c \in Copies : Resend(c) \/ Back(c) \/ RegBack(c) \/ RegQuery(c) \/ RegSend(c)
                       \/ Crash(c) \/ StartCheck(c)
  \/ \E m \in msgs : Deliver(m[1], m[2])
  \/ Clone \/ Fresh \/ Retire \/ StrayQuery \/ StraySend
  \/ \E w \in Witnesses : Wipe(w)
  \/ \E w \in Witnesses, v \in Vals : Restore(w, v)

Spec == Init /\ [][Next]_vars

\* Symmetry: the witnesses that are not faulty are interchangeable, and so are the operations.
Sym == Permutations(Witnesses \ (Liars \cup Wipers \cup Restorers)) \cup Permutations(Ops)
SymW == Permutations(Witnesses \ (Liars \cup Wipers \cup Restorers))      \* with SPLIT_OPS

\* One operation per sequence number, across both copies.
NoConflict == \A v1, v2 \in signed : v1.s = v2.s => v1 = v2

\* Backing, kept apart from recording: three witnesses gave a receipt for it, ever.
Backed(v) == Cardinality({w \in Witnesses : <<w, v>> \in acc}) >= T
NoConflictBacked == \A v1, v2 \in OpVals : (Backed(v1) /\ Backed(v2) /\ v1.s = v2.s) => v1 = v2
SignedBacked == \A v \in signed : Backed(v)

=============================================================================
