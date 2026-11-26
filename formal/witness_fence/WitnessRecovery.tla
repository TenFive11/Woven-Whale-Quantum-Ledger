---------------------------- MODULE WitnessRecovery ----------------------------
(*
 * Open item O5.1 (owner's choice option 1, 2026-11-26; research only, no code): exact (2,1)
 * pending-operation recovery on anchored witness sets. Design:
 * docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md.
 *
 * The case: an honest signer recorded R and journalled its next request J, which reached one
 * witness before a crash; at the restart one witness is down. The answers are R, R, J, silent, and
 * change 35 waits (42 of 826 crash-matrix stops). The rule modelled here:
 *
 *  1. Authorisation (Authorise). Only when the start-up check of change 35 neither starts nor
 *     repairs, and the answers are exactly: R from two witnesses, J from one, one silent; J is this
 *     copy's own journalled request and the successor of R (seq + 1). Liars answer whatever they
 *     like, R included. The copy records an authorisation bound to itself, the exact R and J, the
 *     two R-holders, and every witness's generation at that moment (in the code: the three answers
 *     are fresh, signed and bound to the recipients' nonces).
 *  2. Application (DeliverRec). J is sent to the two R-holders only. A recipient applies J only if
 *     its generation is the authorised one and it still holds exactly R; one that already holds
 *     exactly J answers it as a replay. Anything else is refused. Messages are delayed or lost.
 *  3. Start (RecDone). The copy starts at J only on three exact receipts for J: the J-holder's
 *     fresh answer and the recipients' receipts. Never on a mixed count.
 * The authorisation lives in memory: a crash loses it and its receipts, and requests in flight
 * still arrive. After a crash between the two applications the answers are R, J, J, silent, and
 * change 35's own rule resumes the same J (two exact holders, the R-holder behind it).
 *
 * Everything else is WitnessAnchor.tla (change 35 with change 36): an anchor per witness that
 * wipes and restores cannot reach (ANCHOR; FALSE answers from the database, the controls), liars,
 * restorers and wipers, re-enrollment with seeding from every other witness (Replacers), clones and
 * two live copies, crash and resend, late or lost delivery. New here: witnesses may be down (at
 * most MAX_DOWN at a time; a down witness answers nothing and takes nothing, and requests to it
 * wait), and a liar gives one answer per start-up check. Registration is left out (WitnessAnchor
 * covers it): the key starts registered on all four.
 *
 * Switches for the controls: RECOVER (the rule on or off), RECIPIENT_CHECK (FALSE: a recipient
 * overwrites whatever it holds), RECOVER_NEED (receipts needed to start; 3, or 2 for a control).
 *
 * Properties: NoConflict, SignedBacked, NoConflictBacked, NeverForgets as in WitnessAnchor.tla;
 * StartOnThree (every start rests on three distinct witnesses' exact answers or receipts for one
 * state); RecoveredUnique (two copies never both recover different operations at one seq).
 * Reachability (each expected to be violated, to show the case is in the model): NeverRecovers,
 * NeverResumesAfterMidCrash, NeverAuthorisesWithSilentAhead.
 *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Witnesses, Liars, Wipers, Restorers, Replacers, Ops, MaxSeq, MAX_DOWN,
          ANCHOR, RECOVER, RECIPIENT_CHECK, RECOVER_NEED,
          ALLOW_CLONE, SINGLE_LIVE, CLONE_MIN_SEQ, ALLOW_CRASH, ALLOW_RESEND, SPLIT_OPS

ASSUME /\ Liars \subseteq Witnesses /\ Wipers \subseteq Witnesses /\ Restorers \subseteq Witnesses
       /\ Replacers \subseteq Witnesses /\ Cardinality(Witnesses) = 4 /\ MaxSeq \in 1..4
       /\ MAX_DOWN \in 0..2 /\ RECOVER_NEED \in 1..4
       /\ ANCHOR \in BOOLEAN /\ RECOVER \in BOOLEAN /\ RECIPIENT_CHECK \in BOOLEAN
       /\ (Replacers # {} => ANCHOR)
       /\ ALLOW_CLONE \in BOOLEAN /\ SINGLE_LIVE \in BOOLEAN /\ CLONE_MIN_SEQ \in 0..MaxSeq
       /\ ALLOW_CRASH \in BOOLEAN /\ ALLOW_RESEND \in BOOLEAN /\ SPLIT_OPS \in BOOLEAN
       /\ (SPLIT_OPS => Cardinality(Ops) = 2)

T        == 3
Copies   == {"c1", "c2"}
Nothing  == [s |-> -1, d |-> "none"]
Reg      == [s |-> 0, d |-> "reg"]
Empty    == [s |-> -2, d |-> "empty"]
NoReq    == [s |-> -3, d |-> "noreq"]
Unseeded == [s |-> -4, d |-> "unseeded"]
Silent   == [s |-> -5, d |-> "silent"]       \* an answer that did not come
OpVals   == {[s |-> n, d |-> x] : n \in 1..MaxSeq, x \in Ops}
Vals     == OpVals \cup {Reg}
Honest   == Witnesses \ Liars
NoAuth   == [r |-> NoReq, j |-> NoReq, rw |-> {}, g |-> [w \in Witnesses |-> 0]]

VARIABLES db, anch, gen, held, msgs, rmsgs, down, live, last, pending, rcpt, rcptJ, auth,
          started, signed, acc, startW, recovered, midJ
vars == <<db, anch, gen, held, msgs, rmsgs, down, live, last, pending, rcpt, rcptJ, auth,
          started, signed, acc, startW, recovered, midJ>>

TypeOK ==
  /\ db \in [Witnesses -> Vals \cup {Nothing}]
  /\ anch \in [Witnesses -> Vals \cup {Nothing, Unseeded}]
  /\ gen \in [Witnesses -> {0, 1}]
  /\ held \subseteq Vals
  /\ msgs \subseteq (Witnesses \X Vals)
  /\ rmsgs \subseteq (Witnesses \X Copies \X Vals \X OpVals \X {0, 1})
  /\ down \subseteq Witnesses /\ Cardinality(down) <= MAX_DOWN
  /\ live \in [Copies -> BOOLEAN]
  /\ last \in [Copies -> Vals \cup {Empty}]
  /\ pending \in [Copies -> Vals \cup {NoReq}]
  /\ rcpt \in [Copies -> SUBSET Witnesses]
  /\ rcptJ \in [Copies -> SUBSET Witnesses]
  /\ \A c \in Copies : auth[c] = NoAuth \/ (auth[c].r \in Vals /\ auth[c].j \in OpVals /\ auth[c].rw \subseteq Witnesses)
  /\ started \in [Copies -> BOOLEAN]
  /\ signed \subseteq OpVals
  /\ acc \subseteq (Witnesses \X {0, 1} \X OpVals)
  /\ startW \in [Copies -> SUBSET Witnesses]
  /\ recovered \in [Copies -> OpVals \cup {NoReq}]
  /\ midJ \in [Copies -> OpVals \cup {NoReq}]

Init ==
  /\ db = [w \in Witnesses |-> Reg]
  /\ anch = [w \in Witnesses |-> Reg]
  /\ gen = [w \in Witnesses |-> 0]
  /\ held = {Reg}
  /\ msgs = {}
  /\ rmsgs = {}
  /\ down = {}
  /\ live = [c \in Copies |-> c = "c1"]
  /\ last = [c \in Copies |-> IF c = "c1" THEN Reg ELSE Empty]
  /\ pending = [c \in Copies |-> NoReq]
  /\ rcpt = [c \in Copies |-> {}]
  /\ rcptJ = [c \in Copies |-> {}]
  /\ auth = [c \in Copies |-> NoAuth]
  /\ started = [c \in Copies |-> c = "c1"]
  /\ signed = {}
  /\ acc = {}
  /\ startW = [c \in Copies |-> IF c = "c1" THEN Witnesses ELSE {}]
  /\ recovered = [c \in Copies |-> NoReq]
  /\ midJ = [c \in Copies |-> NoReq]

Ans(w) == IF ANCHOR THEN anch[w] ELSE db[w]

Accepts(cur, v) ==
  /\ cur # Unseeded
  /\ \/ cur = Nothing
     \/ v.s > cur.s
     \/ v.s = cur.s /\ v.d = cur.d
Stored(cur, v) == IF cur = Nothing \/ v.s > cur.s THEN v ELSE cur

Put(w, x) ==
  /\ db' = [db EXCEPT ![w] = x]
  /\ anch' = IF ANCHOR THEN [anch EXCEPT ![w] = x] ELSE anch

OwnOp(c) == IF c = "c1" THEN CHOOSE x \in Ops : TRUE ELSE CHOOSE x \in Ops : x # (CHOOSE y \in Ops : TRUE)

Request(c, x) ==
  /\ live[c] /\ started[c] /\ pending[c] = NoReq
  /\ SPLIT_OPS => x = OwnOp(c)
  /\ last[c] \in Vals /\ last[c].s < MaxSeq
  /\ LET v == [s |-> last[c].s + 1, d |-> x] IN
       /\ pending' = [pending EXCEPT ![c] = v]
       /\ rcpt' = [rcpt EXCEPT ![c] = {}]
       /\ msgs' = msgs \cup {<<w, v>> : w \in Witnesses}
  /\ UNCHANGED <<db, anch, gen, held, rmsgs, down, live, last, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Resend(c) ==
  /\ ALLOW_RESEND
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals
  /\ msgs' = msgs \cup {<<w, pending[c]>> : w \in Witnesses}
  /\ UNCHANGED <<db, anch, gen, held, rmsgs, down, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Deliver(w, v) ==
  /\ <<w, v>> \in msgs /\ w \notin down
  /\ msgs' = msgs \ {<<w, v>>}
  /\ LET ok == w \in Liars \/ Accepts(Ans(w), v) IN
       /\ IF w \in Liars \/ ~ok THEN UNCHANGED <<db, anch>> ELSE Put(w, Stored(Ans(w), v))
       /\ held' = IF w \in Liars \/ ~ok THEN held ELSE held \cup {Stored(Ans(w), v)}
       /\ rcpt' = [c \in Copies |-> IF ok /\ live[c] /\ pending[c] = v THEN rcpt[c] \cup {w} ELSE rcpt[c]]
       /\ acc' = IF ok /\ v \in OpVals THEN acc \cup {<<w, gen[w], v>>} ELSE acc
  /\ UNCHANGED <<gen, rmsgs, down, live, last, pending, rcptJ, auth, started, signed, startW, recovered, midJ>>

Back(c) ==
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals /\ Cardinality(rcpt[c]) >= T
  /\ signed' = signed \cup {pending[c]}
  /\ last' = [last EXCEPT ![c] = pending[c]]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, down, live, rcptJ, auth, started, acc, startW, recovered, midJ>>

Clone ==
  /\ ALLOW_CLONE /\ ~live["c2"] /\ last["c2"] = Empty
  /\ last["c1"] \in Vals /\ last["c1"].s >= CLONE_MIN_SEQ
  /\ live' = [live EXCEPT !["c2"] = TRUE]
  /\ last' = [last EXCEPT !["c2"] = last["c1"]]
  /\ pending' = [pending EXCEPT !["c2"] = pending["c1"]]
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, down, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Retire ==
  /\ SINGLE_LIVE /\ live["c1"] /\ live["c2"]
  /\ live' = [live EXCEPT !["c1"] = FALSE]
  /\ started' = [started EXCEPT !["c1"] = FALSE]
  /\ auth' = [auth EXCEPT !["c1"] = NoAuth]
  /\ rcptJ' = [rcptJ EXCEPT !["c1"] = {}]
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, down, last, pending, rcpt, signed, acc, startW, recovered, midJ>>

\* A crash loses what is in memory: receipts, the authorisation. The journal (last, pending) stays.
\* midJ records a crash that fell after a recipient had applied J (the case the owner asked for).
Crash(c) ==
  /\ ALLOW_CRASH
  /\ live[c] /\ (started[c] \/ auth[c] # NoAuth)
  /\ started' = [started EXCEPT ![c] = FALSE]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ rcptJ' = [rcptJ EXCEPT ![c] = {}]
  /\ auth' = [auth EXCEPT ![c] = NoAuth]
  /\ midJ' = IF auth[c] # NoAuth /\ rcptJ[c] \cap auth[c].rw # {}
               THEN [midJ EXCEPT ![c] = auth[c].j] ELSE midJ
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, down, live, last, pending, signed, acc, startW, recovered>>

\* ---- the start-up check: change 35, then the recovery authorisation --------------------------
Answers(la) == [w \in Witnesses |->
                  IF w \in down THEN Silent
                  ELSE IF w \in Liars THEN la[w]
                  ELSE IF Ans(w) = Unseeded THEN Silent
                  ELSE Ans(w)]
HoldA(a, x)  == {w \in Witnesses : a[w] = x}
SilA(a)      == {w \in Witnesses : a[w] = Silent}
OlderA(a, x) == {w \in Witnesses : a[w] \notin {Silent, Nothing} /\ a[w].s < x.s}

StartCheck(c) ==
  /\ live[c] /\ ~started[c] /\ auth[c] = NoAuth /\ last[c] \in Vals
  /\ (SINGLE_LIVE /\ c = "c2") => ~live["c1"]
  /\ \E la \in [Liars \ down -> Vals \cup {Silent}] :
     LET a       == Answers(la)
         R       == last[c]
         J       == pending[c]
         hasJ    == J \in OpVals /\ J # R
         start0  == Cardinality(HoldA(a, R)) >= T \/ (hasJ /\ Cardinality(HoldA(a, J)) >= T)
         Can(x)  == Cardinality(HoldA(a, x)) >= T - 1 /\ OlderA(a, x) # {}
         ch      == IF hasJ /\ Can(J) THEN J ELSE IF Can(R) THEN R ELSE NoReq
         brought == IF start0 \/ ch = NoReq THEN {}
                    ELSE {w \in OlderA(a, ch) : w \in Liars \/ Accepts(Ans(w), ch)}
         honestB == brought \ Liars
         startN  == start0 \/ (ch # NoReq /\ Cardinality(HoldA(a, ch) \cup brought) >= T)
         basis   == IF Cardinality(HoldA(a, R)) >= T THEN HoldA(a, R)
                    ELSE IF hasJ /\ Cardinality(HoldA(a, J)) >= T THEN HoldA(a, J)
                    ELSE HoldA(a, ch) \cup brought
         pattern == /\ RECOVER /\ ~startN /\ ch = NoReq /\ hasJ /\ J.s = R.s + 1
                    /\ Cardinality(HoldA(a, R)) = 2 /\ Cardinality(HoldA(a, J)) = 1
                    /\ Cardinality(SilA(a)) = 1
     IN \/ /\ startN \/ ch # NoReq
           /\ db' = [w \in Witnesses |-> IF w \in honestB THEN ch ELSE db[w]]
           /\ anch' = IF ANCHOR THEN [w \in Witnesses |-> IF w \in honestB THEN ch ELSE anch[w]] ELSE anch
           /\ held' = IF honestB = {} THEN held ELSE held \cup {ch}
           /\ acc' = IF ch \in OpVals THEN acc \cup {<<w, gen[w], ch>> : w \in brought} ELSE acc
           /\ started' = [started EXCEPT ![c] = startN]
           /\ startW' = IF startN THEN [startW EXCEPT ![c] = basis] ELSE startW
           /\ UNCHANGED <<rmsgs, rcptJ, auth>>
        \/ /\ pattern
           /\ auth' = [auth EXCEPT ![c] = [r |-> R, j |-> J, rw |-> HoldA(a, R), g |-> gen]]
           /\ rmsgs' = rmsgs \cup {<<w, c, R, J, gen[w]>> : w \in HoldA(a, R)}
           /\ rcptJ' = [rcptJ EXCEPT ![c] = HoldA(a, J)]      \* the J-holder's fresh exact answer
           \* A signed answer stating J exactly is a receipt for J (in the code it counts as one),
           \* whoever gave it, a liar included.
           /\ acc' = acc \cup {<<w, gen[w], J>> : w \in HoldA(a, J)}
           /\ UNCHANGED <<db, anch, held, started, startW>>
  /\ UNCHANGED <<gen, msgs, down, live, last, pending, rcpt, signed, recovered, midJ>>

\* ---- recovery: a recipient applies J only while it holds exactly R (or replays exact J) -------
DeliverRec(m) ==
  /\ m \in rmsgs
  /\ LET w == m[1]
         c == m[2]
         r == m[3]
         j == m[4]
         g == m[5]
         ok == \/ w \in Liars
               \/ /\ gen[w] = g /\ Ans(w) # Unseeded
                  /\ (RECIPIENT_CHECK => Ans(w) \in {r, j})
         store == w \notin Liars /\ ok /\ Ans(w) # j
         counts == ok /\ live[c] /\ auth[c] # NoAuth /\ auth[c].j = j /\ w \in auth[c].rw
     IN /\ w \notin down
        /\ rmsgs' = rmsgs \ {m}
        /\ IF store THEN Put(w, j) ELSE UNCHANGED <<db, anch>>
        /\ held' = IF store THEN held \cup {j} ELSE held
        /\ acc' = IF ok THEN acc \cup {<<w, gen[w], j>>} ELSE acc
        /\ rcptJ' = IF counts THEN [rcptJ EXCEPT ![c] = rcptJ[c] \cup {w}] ELSE rcptJ
  /\ UNCHANGED <<gen, msgs, down, live, last, pending, rcpt, auth, started, signed, startW, recovered, midJ>>

RecDone(c) ==
  /\ live[c] /\ ~started[c] /\ auth[c] # NoAuth /\ Cardinality(rcptJ[c]) >= RECOVER_NEED
  /\ started' = [started EXCEPT ![c] = TRUE]
  /\ last' = [last EXCEPT ![c] = auth[c].j]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ signed' = signed \cup {auth[c].j}
  /\ recovered' = [recovered EXCEPT ![c] = auth[c].j]
  /\ startW' = [startW EXCEPT ![c] = rcptJ[c]]
  /\ auth' = [auth EXCEPT ![c] = NoAuth]
  /\ rcptJ' = [rcptJ EXCEPT ![c] = {}]
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, down, live, rcpt, acc, midJ>>

\* ---- witnesses: down and up, faults, re-enrollment -------------------------------------------
GoDown(w) ==
  /\ w \notin down /\ Cardinality(down) < MAX_DOWN
  /\ down' = down \cup {w}
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

ComeUp(w) ==
  /\ w \in down
  /\ down' = down \ {w}
  /\ UNCHANGED <<db, anch, gen, held, msgs, rmsgs, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Wipe(w) ==
  /\ w \in Wipers /\ db[w] # Nothing
  /\ db' = [db EXCEPT ![w] = Nothing]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ rmsgs' = {m \in rmsgs : m[1] # w}
  /\ UNCHANGED <<anch, gen, held, down, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Restore(w, v) ==
  /\ w \in Restorers /\ v \in held /\ v # db[w]
  /\ db[w] = Nothing \/ v.s <= db[w].s
  /\ db' = [db EXCEPT ![w] = v]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ rmsgs' = {m \in rmsgs : m[1] # w}
  /\ UNCHANGED <<anch, gen, held, down, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

\* Re-enrollment as in WitnessAnchor.tla: the quiet period voids old-generation receipts in hand.
Replace(w) ==
  /\ w \in Replacers /\ gen[w] = 0
  /\ gen' = [gen EXCEPT ![w] = 1]
  /\ anch' = [anch EXCEPT ![w] = Unseeded]
  /\ db' = [db EXCEPT ![w] = Nothing]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ rmsgs' = {m \in rmsgs : m[1] # w}
  /\ rcpt' = [c \in Copies |-> rcpt[c] \ {w}]
  /\ rcptJ' = [c \in Copies |-> rcptJ[c] \ {w}]
  /\ UNCHANGED <<held, down, live, last, pending, auth, started, signed, acc, startW, recovered, midJ>>

Seed(w) ==
  /\ ANCHOR /\ anch[w] = Unseeded
  /\ LET O == Witnesses \ {w} IN
       /\ \A o \in O : o \notin down /\ Ans(o) # Unseeded
       /\ \E S \in Vals :
            /\ \A o \in O \ Liars : Ans(o) = S
            /\ Put(w, S)
            /\ held' = held \cup {S}
  /\ UNCHANGED <<gen, msgs, rmsgs, down, live, last, pending, rcpt, rcptJ, auth, started, signed, acc, startW, recovered, midJ>>

Next ==
  \/ \E c \in Copies, x \in Ops : Request(c, x)
  \/ \E c \in Copies : Resend(c) \/ Back(c) \/ Crash(c) \/ StartCheck(c) \/ RecDone(c)
  \/ \E m \in msgs : Deliver(m[1], m[2])
  \/ \E m \in rmsgs : DeliverRec(m)
  \/ Clone \/ Retire
  \/ \E w \in Witnesses : GoDown(w) \/ ComeUp(w) \/ Wipe(w) \/ Replace(w) \/ Seed(w)
  \/ \E w \in Witnesses, v \in Vals : Restore(w, v)

Spec == Init /\ [][Next]_vars

SymW == Permutations(Witnesses \ (Liars \cup Wipers \cup Restorers \cup Replacers))

\* ---- safety -------------------------------------------------------------------------------------
NoConflict == \A v1, v2 \in signed : v1.s = v2.s => v1 = v2
Backed(v) == Cardinality({w \in Witnesses : <<w, gen[w], v>> \in acc}) >= T
BackedEver(v) == Cardinality({w \in Witnesses : \E g \in {0, 1} : <<w, g, v>> \in acc}) >= T
NoConflictBacked == \A v1, v2 \in OpVals : (Backed(v1) /\ Backed(v2) /\ v1.s = v2.s) => v1 = v2
SignedBacked == \A v \in signed : BackedEver(v)
NeverForgets ==
  ANCHOR => \A w \in Honest \ Replacers : \A v \in OpVals : <<w, 0, v>> \in acc => anch[w].s >= v.s
StartOnThree == \A c \in Copies : started[c] => Cardinality(startW[c]) >= T
RecoveredUnique ==
  \A c1, c2 \in Copies : (recovered[c1] \in OpVals /\ recovered[c2] \in OpVals /\ recovered[c1].s = recovered[c2].s)
                           => recovered[c1] = recovered[c2]

\* ---- reachability: each must be violated, or the case it names is not in the model ------------
NeverRecovers == \A c \in Copies : recovered[c] = NoReq
NeverResumesAfterMidCrash ==
  \A c \in Copies : ~(midJ[c] \in OpVals /\ started[c] /\ (last[c] = midJ[c] \/ pending[c] = midJ[c]))
NeverAuthorisesWithSilentAhead ==
  \A c \in Copies : ~(auth[c] # NoAuth /\ \E w \in down : Ans(w) \in Vals /\ Ans(w).s > auth[c].r.s)

=============================================================================
