---------------------------- MODULE WitnessAnchor ----------------------------
(*
 * Open item O5 (docs/research/woven-maths-current.md, design in
 * docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md): the witness fence of
 * WitnessFence.tla under change 35 (EXACT), with a rollback-resistant anchor per witness
 * (change 36 of verification/run_p5_multiheight_testnet.py).
 *
 * Everything not stated here is as in WitnessFence.tla (same abstractions, same faults, same
 * properties); this module fixes EXACT = TRUE and BIND_DIGEST = TRUE, the code's rules.
 *
 * Each witness has two stores:
 *  - db[w]: its database, which faults can wipe or restore to an older value (as wm in
 *    WitnessFence.tla);
 *  - anch[w]: its anchor (ANCHOR = TRUE). Every acknowledged write is bound into it before the
 *    receipt, and every answer and storage decision reads it, not the database. Wipes and
 *    restores do not touch it (the trust assumption: a TPM or HSM counter with a state digest).
 *    The database is a plaintext cache; in the code a row that disagrees with the anchor is
 *    dropped, and the key is answered from the anchor (anchored-only). Here that is: answers
 *    come from anch.
 * With ANCHOR = FALSE answers come from db and the module is WitnessFence.tla under change 35
 * (the controls: they must reproduce its residuals). ANCHOR_ROLLBACK = TRUE (a negative
 * control) lets wipes and restores reach the anchor as well, which is what an anchor in
 * rollbackable storage would be.
 *
 * Replacement and seeding (controlled re-enrollment):
 *  - Replace(w), w in Replacers: the witness loses its anchor and its database (the machine is
 *    replaced) and comes back under generation 1, with a new signing key, holding Unseeded for
 *    the key. Requests in flight to it are lost. Its old-generation receipts no longer count
 *    toward anything: they leave every copy's hand (rcpt). In the code a copy counts receipts only
 *    within one exchange round (at most WITNESS_EXCHANGE_DEADLINE_S + 1 s), and a re-enrolled
 *    witness takes no seed for ANCHOR_REENROLL_QUIET_S, longer than a round, so no round holds a
 *    receipt from before the replacement together with one given after it. Found by this model:
 *    without that, a copy holding an old receipt, a liar and the seeded witness backed two
 *    operations at one seq (results/an1_liar_replace.no-quiet.out). acc keeps every receipt with
 *    its generation: Backed counts the witnesses' current generations; SignedBacked counts any.
 *  - An Unseeded witness is silent: it answers no query, takes no request and blocks a
 *    registration (which needs all four).
 *  - Seed(w): with SEED_ALL, every other witness must answer (none Unseeded) and every honest
 *    one must hold the same exact value S (liars agree with anything); then w anchors S. The
 *    answers are read in one step: in the code they are bound to a fresh nonce, so none is an
 *    old answer kept and replayed, and an honest witness never goes back, so a later read only
 *    holds a newer value. With SEED_ALL = FALSE (a negative control) two of the other three
 *    holding S (liars count) is enough.
 *
 * Properties: NoConflict, SignedBacked, NoConflictBacked as in WitnessFence.tla, and
 * NeverForgets: an honest anchored witness that was not replaced never holds an older value
 * than one it gave a receipt for.
 *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Witnesses, Liars, Wipers, Restorers, Replacers, Ops, MaxSeq,
          ANCHOR, ANCHOR_ROLLBACK, SEED_ALL,
          ALLOW_CLONE, ALLOW_FRESH, SINGLE_LIVE, STRAY_REG, CLONE_MIN_SEQ,
          ALLOW_CRASH, ALLOW_RESEND, SPLIT_OPS

ASSUME /\ Liars \subseteq Witnesses /\ Wipers \subseteq Witnesses /\ Restorers \subseteq Witnesses
       /\ Replacers \subseteq Witnesses /\ Cardinality(Witnesses) = 4 /\ MaxSeq \in 1..4
       /\ ANCHOR \in BOOLEAN /\ ANCHOR_ROLLBACK \in BOOLEAN /\ SEED_ALL \in BOOLEAN
       /\ (Replacers # {} => ANCHOR)
       /\ ALLOW_CLONE \in BOOLEAN /\ ALLOW_FRESH \in BOOLEAN
       /\ SINGLE_LIVE \in BOOLEAN /\ STRAY_REG \in BOOLEAN /\ CLONE_MIN_SEQ \in 0..MaxSeq
       /\ ALLOW_CRASH \in BOOLEAN /\ ALLOW_RESEND \in BOOLEAN /\ SPLIT_OPS \in BOOLEAN
       /\ (SPLIT_OPS => Cardinality(Ops) = 2)

T        == 3
Copies   == {"c1", "c2"}
Nothing  == [s |-> -1, d |-> "none"]
Reg      == [s |-> 0, d |-> "reg"]
Empty    == [s |-> -2, d |-> "empty"]
NoReq    == [s |-> -3, d |-> "noreq"]
Unseeded == [s |-> -4, d |-> "unseeded"]     \* a re-enrolled witness before it is seeded
OpVals   == {[s |-> n, d |-> x] : n \in 1..MaxSeq, x \in Ops}
Vals     == OpVals \cup {Reg}
Honest   == Witnesses \ Liars

VARIABLES db, anch, gen, held, msgs, live, last, pending, rcpt, started, refused, regok, signed, stray, acc
vars == <<db, anch, gen, held, msgs, live, last, pending, rcpt, started, refused, regok, signed, stray, acc>>

TypeOK ==
  /\ db \in [Witnesses -> Vals \cup {Nothing}]
  /\ anch \in [Witnesses -> Vals \cup {Nothing, Unseeded}]
  /\ gen \in [Witnesses -> {0, 1}]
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
  /\ acc \subseteq (Witnesses \X {0, 1} \X OpVals)

Init ==
  /\ db = [w \in Witnesses |-> Reg]
  /\ anch = [w \in Witnesses |-> Reg]
  /\ gen = [w \in Witnesses |-> 0]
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

\* What a witness answers with and decides on: the anchor if there is one, else the database.
Ans(w) == IF ANCHOR THEN anch[w] ELSE db[w]

\* The witness storage rule (changes 20 and 24).
Accepts(cur, v) ==
  /\ cur # Unseeded
  /\ \/ cur = Nothing
     \/ v.s > cur.s
     \/ v.s = cur.s /\ v.d = cur.d
Stored(cur, v) == IF cur = Nothing \/ v.s > cur.s THEN v ELSE cur

\* An honest witness stores x: the anchor first (if any), then the database (the cache heals).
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
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, live, last, started, refused, regok, signed>>

Resend(c) ==
  /\ ALLOW_RESEND
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals
  /\ msgs' = msgs \cup {<<w, pending[c]>> : w \in Witnesses}
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

Deliver(w, v) ==
  /\ <<w, v>> \in msgs
  /\ msgs' = msgs \ {<<w, v>>}
  /\ LET ok == w \in Liars \/ Accepts(Ans(w), v) IN
       /\ IF w \in Liars \/ ~ok THEN UNCHANGED <<db, anch>> ELSE Put(w, Stored(Ans(w), v))
       /\ held' = IF w \in Liars \/ ~ok THEN held ELSE held \cup {Stored(Ans(w), v)}
       /\ rcpt' = [c \in Copies |-> IF ok /\ live[c] /\ pending[c] = v THEN rcpt[c] \cup {w} ELSE rcpt[c]]
       /\ acc' = IF ok /\ v \in OpVals THEN acc \cup {<<w, gen[w], v>>} ELSE acc
  /\ UNCHANGED <<gen, stray, live, last, pending, started, refused, regok, signed>>

Back(c) ==
  /\ live[c] /\ started[c] /\ pending[c] \in OpVals /\ Cardinality(rcpt[c]) >= T
  /\ signed' = signed \cup {pending[c]}
  /\ last' = [last EXCEPT ![c] = pending[c]]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, live, started, refused, regok>>

RegBack(c) ==
  /\ live[c] /\ pending[c] = Reg /\ rcpt[c] = Witnesses
  /\ last' = [last EXCEPT ![c] = Reg]
  /\ pending' = [pending EXCEPT ![c] = NoReq]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, live, started, refused, regok, signed>>

Clone ==
  /\ ALLOW_CLONE /\ ~live["c2"] /\ last["c2"] = Empty /\ ~refused["c2"] /\ ~regok["c2"]
  /\ last["c1"] \in Vals /\ last["c1"].s >= CLONE_MIN_SEQ
  /\ live' = [live EXCEPT !["c2"] = TRUE]
  /\ last' = [last EXCEPT !["c2"] = last["c1"]]
  /\ pending' = [pending EXCEPT !["c2"] = pending["c1"]]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, rcpt, started, refused, regok, signed>>

Fresh ==
  /\ ALLOW_FRESH /\ ~live["c2"] /\ last["c2"] = Empty /\ ~refused["c2"] /\ ~regok["c2"]
  /\ live' = [live EXCEPT !["c2"] = TRUE]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, last, pending, rcpt, started, refused, regok, signed>>

\* Registration (change 30): refused on any history; an Unseeded witness makes it undecided.
RegQuery(c) ==
  /\ live[c] /\ last[c] = Empty /\ ~refused[c] /\ ~regok[c]
  /\ IF \E w \in Honest : Ans(w) \notin {Nothing, Reg, Unseeded}
       THEN /\ refused' = [refused EXCEPT ![c] = TRUE] /\ UNCHANGED regok
       ELSE /\ \A w \in Honest : Ans(w) # Unseeded
            /\ regok' = [regok EXCEPT ![c] = TRUE] /\ UNCHANGED refused
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, live, last, pending, rcpt, started, signed>>

RegSend(c) ==
  /\ live[c] /\ last[c] = Empty /\ regok[c]
  /\ pending' = [pending EXCEPT ![c] = Reg]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ regok' = [regok EXCEPT ![c] = FALSE]
  /\ msgs' = msgs \cup {<<w, Reg>> : w \in Witnesses}
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, live, last, started, refused, signed>>

Crash(c) ==
  /\ ALLOW_CRASH
  /\ live[c] /\ started[c]
  /\ started' = [started EXCEPT ![c] = FALSE]
  /\ rcpt' = [rcpt EXCEPT ![c] = {}]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, live, last, pending, refused, regok, signed>>

\* Change 35 (O1-32B, EXACT_TARGET), reading Ans; an Unseeded witness is silent.
StartCheck(c) ==
  /\ live[c] /\ ~started[c] /\ last[c] \in Vals /\ pending[c] # Reg
  /\ (SINGLE_LIVE /\ c = "c2") => ~live["c1"]
  /\ LET R       == last[c]
         J       == pending[c]
         hasJ    == J \in OpVals /\ J # R
         Hold(x) == {w \in Witnesses : w \in Liars \/ Ans(w) = x}
         Bh(x)   == {w \in Honest : Ans(w) \notin {Nothing, Unseeded} /\ Ans(w).s < x.s}
         Can(x)  == Cardinality(Hold(x)) >= T - 1 /\ Bh(x) # {}
         auth    == Cardinality(Hold(R)) >= T \/ (hasJ /\ Cardinality(Hold(J)) >= T)
         ch      == IF hasJ /\ Can(J) THEN J ELSE IF Can(R) THEN R ELSE NoReq
         brought == IF auth \/ ch = NoReq THEN {} ELSE Bh(ch)
     IN /\ db' = [w \in Witnesses |-> IF w \in brought THEN ch ELSE db[w]]
        /\ anch' = IF ANCHOR THEN [w \in Witnesses |-> IF w \in brought THEN ch ELSE anch[w]] ELSE anch
        /\ held' = IF brought = {} THEN held ELSE held \cup {ch}
        /\ acc' = IF ch \in OpVals THEN acc \cup {<<w, gen[w], ch>> : w \in brought} ELSE acc
        /\ started' = [started EXCEPT ![c] = auth \/ (ch # NoReq /\ Cardinality(Hold(ch)) + Cardinality(brought) >= T)]
  /\ UNCHANGED <<gen, stray, msgs, live, last, pending, rcpt, refused, regok, signed>>

Retire ==
  /\ SINGLE_LIVE /\ live["c1"] /\ live["c2"]
  /\ live' = [live EXCEPT !["c1"] = FALSE]
  /\ started' = [started EXCEPT !["c1"] = FALSE]
  /\ UNCHANGED <<db, anch, gen, stray, acc, held, msgs, last, pending, rcpt, refused, regok, signed>>

StrayQuery ==
  /\ STRAY_REG /\ stray = "idle" /\ \A w \in Honest : Ans(w) \in {Nothing, Reg}
  /\ stray' = "ok"
  /\ UNCHANGED <<db, anch, gen, acc, held, msgs, live, last, pending, rcpt, started, refused, regok, signed>>

StraySend ==
  /\ stray = "ok"
  /\ stray' = "sent"
  /\ msgs' = msgs \cup {<<w, Reg>> : w \in Witnesses}
  /\ UNCHANGED <<db, anch, gen, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

\* ---- witness faults: they reach the database; the anchor only under ANCHOR_ROLLBACK ------
Wipe(w) ==
  /\ w \in Wipers /\ db[w] # Nothing
  /\ db' = [db EXCEPT ![w] = Nothing]
  /\ anch' = IF ANCHOR /\ ANCHOR_ROLLBACK /\ anch[w] # Unseeded THEN [anch EXCEPT ![w] = Nothing] ELSE anch
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ UNCHANGED <<gen, stray, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

Restore(w, v) ==
  /\ w \in Restorers /\ v \in held /\ v # db[w]
  /\ db[w] = Nothing \/ v.s <= db[w].s
  /\ db' = [db EXCEPT ![w] = v]
  /\ anch' = IF ANCHOR /\ ANCHOR_ROLLBACK /\ anch[w] # Unseeded THEN [anch EXCEPT ![w] = v] ELSE anch
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ UNCHANGED <<gen, stray, acc, held, live, last, pending, rcpt, started, refused, regok, signed>>

\* ---- controlled re-enrollment ---------------------------------------------------------------
Replace(w) ==
  /\ w \in Replacers /\ gen[w] = 0
  /\ gen' = [gen EXCEPT ![w] = 1]
  /\ anch' = [anch EXCEPT ![w] = Unseeded]
  /\ db' = [db EXCEPT ![w] = Nothing]
  /\ msgs' = {m \in msgs : m[1] # w}
  /\ rcpt' = [c \in Copies |-> rcpt[c] \ {w}]          \* old-generation receipts no longer count
  /\ UNCHANGED <<stray, acc, held, live, last, pending, started, refused, regok, signed>>

Seed(w) ==
  /\ ANCHOR /\ anch[w] = Unseeded
  /\ LET O == Witnesses \ {w} IN
       /\ \A o \in O : Ans(o) # Unseeded
       /\ \E S \in Vals :
            /\ IF SEED_ALL THEN \A o \in O \ Liars : Ans(o) = S
                           ELSE Cardinality({o \in O : o \in Liars \/ Ans(o) = S}) >= 2
            /\ Put(w, S)
            /\ held' = held \cup {S}
  /\ UNCHANGED <<gen, stray, acc, msgs, live, last, pending, rcpt, started, refused, regok, signed>>

Next ==
  \/ \E c \in Copies, x \in Ops : Request(c, x)
  \/ \E c \in Copies : Resend(c) \/ Back(c) \/ RegBack(c) \/ RegQuery(c) \/ RegSend(c)
                       \/ Crash(c) \/ StartCheck(c)
  \/ \E m \in msgs : Deliver(m[1], m[2])
  \/ Clone \/ Fresh \/ Retire \/ StrayQuery \/ StraySend
  \/ \E w \in Witnesses : Wipe(w) \/ Replace(w) \/ Seed(w)
  \/ \E w \in Witnesses, v \in Vals : Restore(w, v)

Spec == Init /\ [][Next]_vars

SymW == Permutations(Witnesses \ (Liars \cup Wipers \cup Restorers \cup Replacers))
Sym  == SymW \cup Permutations(Ops)          \* without SPLIT_OPS the two operations are interchangeable too

NoConflict == \A v1, v2 \in signed : v1.s = v2.s => v1 = v2
\* Backed: three receipts that copies still count (each from its witness's current generation).
\* BackedEver: three receipts ever given, of any generation (what SignedBacked needs).
Backed(v) == Cardinality({w \in Witnesses : <<w, gen[w], v>> \in acc}) >= T
BackedEver(v) == Cardinality({w \in Witnesses : \E g \in {0, 1} : <<w, g, v>> \in acc}) >= T
NoConflictBacked == \A v1, v2 \in OpVals : (Backed(v1) /\ Backed(v2) /\ v1.s = v2.s) => v1 = v2
SignedBacked == \A v \in signed : BackedEver(v)

\* The anchor's own property: an honest witness that kept its anchor never answers an older value
\* than one it gave a receipt for.
NeverForgets ==
  (ANCHOR /\ ~ANCHOR_ROLLBACK) =>
    \A w \in Honest \ Replacers : \A v \in OpVals : <<w, 0, v>> \in acc => anch[w].s >= v.s

=============================================================================
