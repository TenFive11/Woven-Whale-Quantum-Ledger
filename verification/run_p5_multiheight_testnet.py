#!/usr/bin/env python3
"""
run_p5_multiheight_testnet.py
Multi-process, multi-height Woven Product-Quorum consensus testnet integrating:
  - Pure-Python RFC 8032 Ed25519
  - Multi-height MandatoryDurableSigner (DELETE/FULL SQLite, append-only triggers,
    2-phase precommit_intents, certified MAdvanceHeight + fail-closed PinnedPolicy)
  - Pinned TLS 1.3 mTLS mesh (per-validator client cert bound to key_id on all
    4 persistent SQLite witness daemons AND peer-to-peer validator transport)
  - 4 live multi-process campaigns:
      C1: Clean multi-height (h=0..3) + certified dynamic roster handoff Epoch 1 -> Epoch 2
      C2: Fail-closed halt on unpinned successor epoch (Epoch 99)
      C3: Active Byzantine equivocation (1 Warp + 1 Weft, in-bound) across h=0..3
      C4: Mid-height OS SIGKILL (-9) + timeout round-change + certified catch-up & rejoin

Dependencies: Python 3.10+ stdlib + `openssl` CLI.
Scope: Local 127.0.0.1 loopback integration (production_mode=False).
Multi-host WAN P5 + tc netem + paired CometBFT + G2 physical isolation remain OPEN.
Disposition: RESEARCH_GO / PRODUCTION_NO_GO.

Changes from the supplied Drop B (SHA-256 fd2cf7f5...), each covered by
verification/test_p5_liveness.py, verification/test_p5_hidden_lock.py (9 to 16, 23 and 25),
verification/test_p0_f1_f2_controls.py (17 to 20 and 24) or the campaigns:
  1. Round skip on a weak certificate: a node jumps to the highest round r' > r in
     which current-roster votes include more than fW Warp or more than fE Weft
     signers, i.e. at least one honest validator (skip_target_round).
     Supplied behaviour: rounds advanced only on local timeouts, so honest nodes
     drifted apart (C3: 39 vs 77 timeouts) and never shared a quorum round.
  2. Timeout backoff: every step in round r waits round_timeout(base, r) =
     base * (1 + TIMEOUT_BACKOFF * r), and the signer refuses timeout evidence below
     it. Supplied behaviour: constant timeouts, which livelock whenever one step
     takes longer than the timeout.
  3. Ed25519 verification results are memoized. Verification is a pure function, so
     results are identical; periodic rebroadcasts re-verify the same signatures, and
     uncached this needed about 4.5 CPUs for 10 validators (C1 never committed h=0
     on 4 vCPU).
  4. Timing scales with available CPUs: TIME_SCALE = max(1, 4 / usable CPUs), or
     WOVEN_P5_TIME_SCALE. It multiplies harness deadlines (campaign waits, per-node max
     runtime) and each validator's base step timeout, which the supplied campaigns
     tuned for 4 fast CPUs; on the 2-CPU CI runner C3 rounds expired before honest
     steps finished (zero honest slack). The scale used is in the results file.
  5. Commit certificates: the newest is rebroadcast every 0.2 s tick, all of them every
     FULL_CERT_EVERY ticks. Supplied behaviour re-sent every certificate every tick,
     about half of all mTLS sends and growing per height; on 2 CPUs C3 failed 3/10.
  6. Diagnostics only: status files carry the current round, the last signer
     rejection and per-epoch signed-vote counts; campaign failures print per-node state.
  8. Witness attestation and continuity queries contact all 4 witnesses concurrently
     (still all 4, same 3-of-4 threshold). Serial contact measured 144 ms p50 /
     243 ms max per vote in C3 on 2 CPUs, longer than early-round step timeouts.
  7. C1's "newcomers sign epoch 2" check reads each node's durable signed_slots instead
     of requiring w5/e5 inside the first-assembled commit QC. The six incumbents alone
     are an epoch-2 quorum, so QC membership depended on message order (failed 1 of 3
     runs on 2 CPUs with both newcomers on time). Added: retired w4/e4 sign 0 epoch-2
     votes, which the supplied campaign claimed but did not check.
  9. A validator that may not prevote a proposal prevotes Nil at once (the published
     Tendermint rule "else prevote nil"): signer method sign_prevote_nil_rejected, which
     itself checks that the proposal is valid and that the lock rule refuses it. The lock
     rule moved unchanged out of sign_prevote_value into _lock_refusal so both use it.
     The node loop calls the new method when sign_prevote_value is refused and counts
     the calls in the status metric nil_on_reject. Not changed: a validator whose
     precommit is refused still waits for a round skip. Earlier
     behaviour: a locked validator holding a proposal for another value neither voted nor
     timed out, moved on only by round skip, and so reached its own proposer round after
     the others had prevoted Nil. One Byzantine validator per axis could stall a height
     that way by showing a prevote quorum to a single honest validator
     (verification/test_p5_hidden_lock.py: no commit in 22 s and 13 rounds).
 10. A locked proposer attaches the prevote certificate behind its lock (signer method
     lock_proof, read from lock_history) as valid_round and proof_qc. The signer already
     verified such proofs; no proposer ever sent one. Earlier behaviour: every proposal
     had valid_round -1, so two honest validators locked on different values could never
     vote for the same value again (the double-lock test, which still failed after 9).
 11. The prevote certificate behind a lock is relayed, and an honest proposer proposes the
     value of the newest certificate it knows. A validator that locks attaches the
     certificate to its precommit message ("lock_cert"); every node keeps the newest
     certificate it has verified for the open height (signer method verify_lock_cert, the
     same checks as an unlock proof) and learns from precommits and from proposals' proofs.
     There is no periodic re-send: sent on every 0.2 s tick it was a fifth of all messages
     and cost rounds, and a certificate missed that way still arrives with the next proposal
     that carries it.
     choose_proposal picks the proposal: the newest certificate from an earlier round with
     its value, else the proposer's locked value, else the scheduled value. Knowing a
     certificate never locks a validator, and no signer voting rule changed. Earlier
     behaviour (9 and 10 alone): only the lock holder knew of its lock, so a height
     committed at the holder's proposer round at best, and one Byzantine validator per axis
     could keep two holders re-locking in turn, each proof always older than the other's
     lock (the alternating test: no commit in 44 s and 14 rounds).
     Not changed, and open: a lock taken so late in a round that its certificate reaches
     the next proposer after that proposer has proposed is still unknown to it, and that
     round fails. A Byzantine validator that times a prevote into that gap in every round
     could still hold a height open. Closing it needs a wait before proposing, or before
     leaving a round, that outlasts the relay (the job of Tendermint's precommit timeout).
     The certificate is also sent only once, with the precommit: a send that fails is not
     repeated, so a proposer can miss a certificate without the lock being late, until a
     proposal that carries it reaches that proposer.
 12. A peer message is dropped and counted (malformed_msgs) whatever it raises while it is
     parsed or checked, instead of ending the process, and verify_proposal refuses a
     proposal whose value is not a string, is not UTF-8 text, or is longer than
     MAX_PROPOSAL_VALUE_LEN bytes, the longest lock value a witness stores. Earlier behaviour: any JSON a peer with a pinned
     certificate sent that was not the expected object raised in the node loop and the
     validator exited (a first version of this change still let JSON's Infinity through,
     which raises OverflowError); a proposal with a valid signature and a list as its
     value, or text with an unpaired surrogate, was accepted and the validator exited when
     it tried to store its prevote. The scenarios and the campaigns assert the counter is
     zero when no such message is sent.
 13. A vote is stored only if it could stand in a certificate (vote_fits_certificate:
     field types, kind PREVOTE or PRECOMMIT, pinned epoch, that roster's domain, signer on
     the roster). Earlier behaviour: any vote with a valid signature from a roster member
     was stored, votes of any other kind among the precommits. Certificates are built from
     every stored vote for a (epoch, height, round, value) and fail verification as a
     whole, so one validator's prevote signed for another domain stopped every honest
     precommit, and one such precommit made every honest validator halt fail-closed.
 14. A witness stores an ADVANCE request only if its fields can be stored
     (witness_request_storable: integer ranges, a lock value that is UTF-8 text), and rolls
     back if a statement fails. Earlier behaviour: the fields were converted with int() and
     str() and written inside a transaction on the daemon's one database connection. A
     height of 10^30, which any validator may send about its own key, raised in the INSERT
     and left the transaction open; every later ADVANCE from every validator then failed,
     no validator could sign, and each exited at its next Nil vote
     ("mTLS witness quorum failed: 0 < 3"). The transaction lives in witness_store_advance.
 15. Harness only: TestnetRig takes its ports from outside the kernel's ephemeral range
     (_free_port). Earlier behaviour: bind(0), which returns a port inside that range; an
     outgoing connection of another process could be given the same number before the
     validator bound it, and the validator exited with "Address already in use" (seen on
     2026-11-24; the likely cause of the start-up failures recorded earlier).
 16. A witness shortfall is retried. attest_advance raises WitnessShortfall (a
     SignerRejection) when fewer than the threshold attest, and the node loop then waits
     one base timeout and asks again (how: change 17). Earlier behaviour: the two Nil-vote
     branches did not catch the rejection and the validator process exited (seen with two
     of four witnesses stopped, and once on a busy machine with all four running); a
     shortfall during the height advance was treated like an unpinned successor epoch and
     the validator halted fail-closed for good. Any other refusal of the advance still halts.
 17. F1 (P4 defect D2, open in Drop B). A witness refuses an ADVANCE whose (height, seq)
     equals its watermark unless max round, lock round and lock value are all the same
     ("conflicting_equal_sequence_advance"); an identical replay is accepted and writes
     nothing. Earlier behaviour: the newer request replaced the watermark, so one key could
     have two different lock states attested at one sequence number.
     With that rule alone an honest validator could be refused for good: after a shortfall
     in which some witnesses recorded the attempt, a retry in another round (or with another
     lock) reused the sequence number with a different payload. So a request the witnesses
     did not back stays pending in the signer, exactly as sent (PendingAttempt), and the
     signer signs nothing else until it is backed: every vote and the height advance are
     refused with WitnessShortfall, and settle_pending sends the same request again. A
     witness that recorded it sees a replay, within one process no witness is ever ahead of
     it, and when it is backed the vote is signed (or the height advanced) as first asked.
     The signature is made only then, and the request stays pending until the result is
     recorded: if recording fails, the same request is still all the signer sends. The node
     loop does this in step 3a. A vote is numbered with the next signed slot's sequence
     number and a height advance keeps the current one, as supplied: only a signature spends
     a number, so failing gains none.
     Rejected on 2026-11-24, after it was pushed in 9e845e0: numbering each attempt with the
     id of its durable intent. Failed attempts then gained numbers, and a stale copy of a
     signer database passed the witnesses after as many shortfalls as it was behind (shown
     with eight; the copy then signed a prevote for V where the original had signed Nil).
     As first written, the pending request lived in memory only: a restart dropped it, and
     a validator restarted while two witnesses held it was quarantined. And the request for
     a prevote did not carry the vote's value, so two live copies at the same state could
     each sign a different prevote in one round. Changes 25 and 24 close those two.
 18. F2 (P4 defect D1, open in Drop B). Timeouts are decided on the signer's own monotonic
     clock (constructor argument clock, time.monotonic by default). start_step_clock takes
     no time from the caller and reads that clock; clocks start only at the signer's height
     and never for a round below one already started; only the newest round can time out,
     so starting a later round early forfeits the earlier timeouts and banks nothing; and
     the prevote clock of a round starts only once the validator has signed its prevote, so
     the two timeouts of one round cannot run side by side.
     TimeoutEvidence.observed_mono_s is the caller's claim and is not used. Earlier
     behaviour: the caller supplied both the start and the observed time, so evidence
     claiming any elapsed time was signed.
 19. Every TLS context (witness server and client, validator server and client) has a
     TLS 1.3 minimum. Earlier behaviour: TLS 1.2, although the description above said 1.3;
     a TLS 1.2-only client completed a handshake with a witness and with a validator.

Changes 20 to 23 come from three adversarial reviews of change 17 on 2026-11-24. Each defect
is in the supplied file too, and each was shown with a failing check before its fix.
 20. A witness never lets a key's sequence number go down: a request is refused as
     "monotonic_regression" if its height or its sequence number is below the watermark's.
     Earlier behaviour: the pair (height, seq) was compared height first. A height advance
     names the next height and the signer's current number, so it was accepted from a signer
     any number of signatures behind. Shown with a copy three behind: it advanced first,
     both copies signed at the new height, and one key released PRECOMMIT V and PRECOMMIT
     Nil for one round, every request answered ok by all four witnesses. With this change
     a copy two or more signatures behind is refused in every vote and every advance, and
     a copy exactly one behind is refused unless its request equals the last one the
     witnesses recorded (since change 24: unless it asks for the very same vote or
     advance). A copy at the same state that advances first shuts the original out instead.
 21. The signer signs no new vote in a round below one it has already voted in
     (_retransmit_or_fence; a vote for a value that it has signed is still handed out again,
     a Nil vote of an older round is not, because change 18 checks its timeout first). Earlier
     behaviour: only the caller kept round order. Asked in the order round 0, round 1,
     round 0, a signer prevoted V, prevoted W, then precommitted and locked V in round 0;
     seven signers and one Byzantine proposer led that way produced commit certificates for
     two values at one height. The node loop does not ask in that order (by reading), but
     the spec's invariant Inv_PrevoteRespectsPriorPrecommit is the signer's to keep.
 22. The signer's process lock is also taken on the database file itself. Earlier behaviour:
     the lock was on a file named after the path, so a second signer opened the same
     database through a symbolic or a hard link, with stale state in memory, and
     precommitted another value with no unlock proof; the witnesses accepted it (a higher
     sequence number) and the restart check did not notice.
 23. A witness that answers wrongly, or not at all, does not end a validator.
     (a) parse_witness_reply: whatever a witness's reply is or raises, that witness counts
     as silent. Earlier behaviour: a reply of [] or null, or a receipt whose signature is a
     number, raised AttributeError or TypeError through the signer and ended the validator
     process, although three healthy witnesses had backed the request; the intent was left
     unresolved, so the validator was quarantined at every later start.
     (b) At start-up the check is decided only when the answers allow it. Three witnesses
     that hold the signer's state start it. It is a mismatch, and final, when the answers
     that agree could not reach three even if every silent witness agreed. Anything else
     is undecided: verify_continuity raises WitnessShortfall, the signer signs nothing
     (continuity_undecided), and the node opens it again every base timeout for as long as
     its run time (open_signer_when_witnesses_answer; the count is the metric
     startup_waits). Earlier behaviour: silence counted as a mismatch and the validator
     ended with exit code 3 (a possible cause of the start-ups that never reported a
     height; not confirmed). The first form of this change (commit bfb28c2) still called
     two agreeing answers, one differing and one silent witness a final mismatch.
     (c) A receipt counts only for what it states: it must name the witness that signed
     it, and attest_advance counts it only if it states exactly the request that was sent
     (verify_continuity: the key that was asked about). Earlier behaviour, also in the
     supplied file: any validly signed receipt counted, whatever it was a receipt for.
     (d) One exchange with a witness has 1.5 s in all: connecting, the handshake, the
     request and the reply share one deadline (WITNESS_EXCHANGE_DEADLINE_S, _exchange,
     read_reply_line). Earlier behaviour, also in the supplied file: each socket operation
     had 1.5 s and the reply as a whole no limit, so one witness sending a byte a second
     stopped every validator that asked it (shown on a real validator process: 0 votes in
     10 s). As first written every request still waited for all four witnesses, so a slow
     witness cost each request up to that deadline; change 26 ends that.

Changes 24 to 26 close the three limits recorded when change 23 was reviewed (2026-11-24).
Each was shown first on the code as it was at commit b30f8f2
(docs/research/probes/fence-limits/ holds the probes and their output before and after).
 24. A witness request names the exact operation it is for. The request, the watermark and
     the signed receipt carry op_digest: SHA-256, under a versioned prefix, of the bytes
     that will be signed (a vote), or of the height left, the value committed there and the
     epoch that follows (a height advance). A witness accepts an equal (height, seq) only
     if the digest is equal too, so one sequence number stands for one vote or one advance
     and for no other. Earlier behaviour: a prevote changes no witness field, so the
     request of a second copy for another prevote in the same round was a replay; shown
     with two live copies, PREVOTE V and PREVOTE Nil both released for one round, both
     signatures valid, every request answered ok by all four witnesses.
     With it, a copy at the same state, or exactly one behind, is refused unless it asks
     for the very same vote or advance, and then it is given that one. Any two sets of
     three witnesses out of four share two, so this holds with one witness that signs
     whatever it is asked, as long as the other three are honest.
     The protocol is versioned (WITNESS_PROTOCOL = 2; "v" in the request and inside what
     the receipt signs). A witness refuses a request in another version and a client counts
     such a receipt as silence. A witness database written before this change is refused
     at start (open_witness_db): there is no migration, because a watermark without a
     digest names no operation.
     The client refuses a witness set whose identities, signing keys or TLS pins are not
     pairwise distinct (keys and pins compared as bytes, so another hexadecimal spelling
     of one key is that key): three of four means nothing if two of the four are one witness.
     Not closed by this: that the four are independent (four machines, four operators);
     on a loopback testnet they are not.
     What it costs: two live copies that ask for different votes at the same moment can
     split the witnesses two and two. Neither is then ever backed, and that validator
     signs nothing more until one copy is removed. Safe, and an operator's error to make.
 25. The pending request is durable. In the transaction that records the intent, and before
     any witness is asked, the signer writes the request and everything needed to finish it
     (the bytes to sign, the proposal and certificates, or the commit certificate of a
     height advance) to pending_requests. Recording the result deletes that row in the
     transaction that inserts the signed slot (or the height commit) and resolves the
     intent. At start-up one unresolved intent with its journal row is a request to
     resume: it is checked against the signed slots (height, epoch, next sequence number,
     round order, the slot not signed yet, the digest of its bytes, the certificate behind a
     lock or a commit) and becomes the pending request again, to be repeated unchanged
     before anything else is signed (settle_pending; the node's step 3a; the metric
     resumed_requests). A journal that does not fit quarantines. The start-up check counts
     a witness as holding the signer's state if it holds the recorded state or that
     journalled request. unbacked_intents (change 17) is gone.
     Earlier behaviour: the pending request and what to do when it was backed were a
     closure in memory. A restart dropped it. With two witnesses holding it the validator
     was quarantined for good; with one, the validator voted differently under that
     sequence number, that witness refused it from then on, and one more witness down
     stopped the validator until the fourth returned. Shown on the real processes too: two
     validators killed during a witness outage and started again both ended quarantined
     (test_p5_hidden_lock.py, fifth check), and with one Byzantine validator per axis the
     height could not commit.
     A signer database written before this change that holds an unresolved intent is
     quarantined at start (no journal row explains it); one without is read as before.
 26. A request returns when three receipts for it are in. _rpc_all asks every witness at
     once, one daemon thread each, and stops waiting as soon as the threshold of valid
     receipts for this request (or, at start-up, of answers that hold the signer's state)
     is reached; otherwise it waits until every witness has answered or run out of time. A
     witness still inside an earlier exchange is not asked again and counts as silent for
     that request, so a slow witness holds one thread, not one per request, and sees the
     requests it does get in order. A request that arrives late is one that was backed, or
     the pending one, since the signer sends no other; the witness stores it if it is ahead
     of what it holds and refuses it otherwise.
     Earlier behaviour: every request waited for all four, so one slow witness cost each
     request the full deadline (measured on a real validator process with one witness
     sending a byte a second: 1,504 ms a request; 22 ms after).
     Not changed: 1.5 s is a limit on socket I/O with numeric addresses. It does not bound
     name resolution, thread scheduling, or the time to verify a receipt.

Change 27 and one repair of change 25 come from the review of changes 24 to 26 (2026-11-24
and 25): a matrix of 826 stops with real SIGKILL against the real witness daemons, and a
stop of the whole cluster at the moment a height commits (docs/research/probes/fence-limits/).
 27. At start-up a witness that is behind the signer's recorded state is brought up to it.
     When fewer than three witnesses hold the signer's state (or its journalled request) and
     one of those that answered holds an older state of this key, verify_continuity sends the
     signer's last recorded operation again and counts a witness that answers with a receipt
     for it. That operation was backed by three witnesses before it was recorded, so it is
     part of the key's history; a witness stores it only if it is ahead of what the witness
     holds, and one that holds anything newer refuses it. A signer whose own database is
     behind gains nothing: a state that three witnesses backed leaves at most one witness
     older than itself, and one witness brought up, with or without one that agrees with
     everything, is not three.
     The operation is sent only to witnesses that answered with an older state, and never to
     one that holds nothing for the key. As first written (commit afa77be) it went to every
     witness and every witness brought up counted, and a review showed what that gave away:
     a witness that lost its database holds nothing, is behind everything and takes whatever
     is ahead, so with three such witnesses a copy of the signer that was behind started and
     signed, where the code at b30f8f2 refused it. A witness that holds nothing is now left
     alone at start-up, whatever the signer's own history (a second form, commit b619ca4,
     still wrote to it when the signer's history was one operation long; a contract review
     showed a copy at its first operation starting with two emptied witnesses and the one
     honest witness that was behind). Such a witness takes the next request the validator
     makes. The cost: a validator restarted while one witness holds nothing for its key and
     another is down waits until the one that is down answers, as before this change.
     What stays: witnesses put back to an OLDER state they once held (a restored backup, not
     an empty database) look like witnesses that are behind. Two of those and the one honest
     witness that may be behind bring a signer that is behind to three; before this change
     it took three witnesses at exactly its state. The fence is built for one faulty witness
     of four and holds for one either way.
     The replay returns as soon as its receipts make three (as first written it waited for
     every witness, 1.5 s longer with one that never answers).
     Earlier behaviour: two witnesses holding the state, one behind and one silent decided
     nothing, and the validator waited for the fourth witness. Change 26 made that common:
     a request returns on three receipts, so a validator stopped right after recording
     leaves the fourth witness one operation behind. In the matrix, 20 of 826 stops ended
     that way with three witnesses up. With the replay none does where the witness that is
     behind holds an older state; the counts on the final code, and the stops that still
     wait under the rule above, are in docs/research/probes/fence-limits/crash_matrix.after.out.
     Repair of change 25 (node loop, step 3a): a height advance resumed after a restart puts
     its commit certificate back into commit_certs, from which it is re-sent. Earlier
     behaviour: the certificate was in the memory of the process that journalled the advance,
     so after a stop of all eight validators at the moment of commit the two that had begun
     to advance moved to the next height and never sent it, and the other six stayed at the
     old height (3 of 3 runs; all eight reach the target after).

Change 29 is a measured option, off by default (2026-11-25; docs/research/probes/timeout-ab/timeout_ab.py
runs the A/B, verification/test_p5_adaptive_timeout.py tests it). With it off, every path
below runs as before: the base timeout is the configured timeout_s and nothing changes it.
 29. Adaptive base timeout (cfg "adaptive_timeout"). The node measures, for each round it
     takes part in, how long after its propose step began the proposal was processed, and how
     long after its prevote step began the third Warp and the third Weft prevote for the
     proposed value were processed. AdaptiveTimeoutEstimator keeps an exponentially weighted
     mean and variance per channel and sets the base to the largest mu + k * sigma, with k from
     Cantelli's inequality at eps / 3 per channel (k = 7.68 at eps = 0.05), clamped to a ceiling.
     By Cantelli and the union bound, a step whose delays had exactly those moments would outlast
     the base with probability at most eps; the moments are estimates from correlated samples,
     so this is a design target, not a guarantee. Until each channel has `warmup` samples the
     base stays at timeout_s. The signer owns a floor (timeout_floor_s) and set_timeout_base
     never goes below it, so nothing through the signer's API makes it accept a timeout before
     the floor (the floor itself comes from the node configuration, which could already set
     timeout_s, and the two share a process here: an API boundary, not a process boundary);
     without the option the floor is timeout_s itself. Timeouts decide liveness only: no rule
     that decides what is signed reads the base except _verify_timeout, which reads it from the
     signer. The round backoff (change 2) applies on top of the adaptive base.
     Delay injection (cfg "net_delay", harness only): each received peer message is handed to
     the node after a delay chosen by injected_delay_s from the sender's and receiver's axes.
     The witness exchanges are not delayed.
     Measured (docs/research/p5-timeouts-availability-registration.md, section 1): no scenario
     differed significantly in latency, so the option stays off.

Change 30 closes RESTART_WAIT_EMPTY_WITNESS by the route the owner's acceptance criterion names
(2026-11-25; verification/test_p5_registration.py failed on the code before it).
 30. Bootstrap registration. A signer database that has signed nothing, committed nothing and
     journalled nothing first registers its key on EVERY witness: an ADVANCE at (height 0,
     seq 0, rounds -1, lock Nil) under registration_digest(key), recorded in key_registration
     only once all four have returned a receipt for it (register_key). Until then the start-up
     is undecided, as with too few answers, unless a witness holds a history for the key, which
     is final (below). No operation has seq 0; a witness that holds
     anything for the key refuses it, and one that holds this registration answers it as a
     replay. So an honest witness of a registered key is never empty: one that never received a
     request holds the registration, an older state, and the start-up replay of change 27 brings
     it up; a witness that holds nothing has lost its database and is still never written to.
     The validator node turns it on (cfg "bootstrap_registration", default true); the signer
     class defaults to off. Earlier behaviour: two witnesses holding the state, one holding
     nothing and one down was a wait (3 of 826 crash-matrix stops), and two holding it and two
     holding nothing with none down was a quarantine. The crash matrix with registration: 826
     stops, no anomaly, no wait (docs/research/probes/fence-limits/crash_matrix.registration.out).
     Nothing is written before every witness has answered that it holds nothing for the key or
     exactly this registration; a witness holding anything else makes it final (RegistrationRefused,
     quarantine). As first committed (cf68550) the ADVANCE went out at once, so a failed
     registration left the seq-0 watermark on witnesses that had lost their databases, the
     replay of change 27 then counted them as behind, and with two wiped witnesses a stale copy
     started (found in the contract review; the test that shows it failed on cf68550).
     Not closed: the check holds at QUERY time only. Between the QUERY and the ADVANCE (one
     exchange, 1.5 s) the key's history can move on and witnesses can lose their databases; the
     ADVANCE then puts the registration back on them, the state they held before, and they look
     behind. With two wiped witnesses and a second live copy of the key in that window a stale
     copy started (docs/research/probes/fence-limits/registration_race_probe.py and its .out):
     the restored-backup limit below, reached by another way.
     What it costs: a new key cannot start while any witness is down, so one faulty witness can
     keep new validators from starting (not make them sign), and one lying witness can make a
     fresh key's refusal final (RegistrationRefused) where it used to be a wait. A witness restored to the
     registration-only state looks behind, like any restored backup. Databases from before this
     change are not registered and behave as before.

 32. The start-up replay of change 27 is sent only when two witnesses already hold the signer's
     state (owner's decision of 2026-11-25; verify_continuity). Closes the registration race
     above: it no longer starts a stale copy (registration_race_probe.after.out), and neither do
     two restored witnesses with one that agrees with everything. Still open: two witnesses
     restored to EXACTLY a stale copy's state, plus a liar or an honest witness that is behind
     it. Crash matrix with registration: 826 stops, 0 anomalies, 0 waits.

 31. Ed25519 by the system's OpenSSL libcrypto (LibcryptoEd25519, through ctypes), so signing
     keys are used by OpenSSL's constant-time code. Signatures are deterministic, so the bytes
     are those of the pure-Python code, which stays as the reference and as a fallback
     (WOVEN_ED25519_BACKEND=python|openssl; unset: libcrypto when it loads and reproduces RFC 8032
     test 1). verification/test_ed25519_libcrypto.py checks both against each other.

 33. Persistent peer connections (open item O11; PeerTransport, read_peer_lines). One pinned TLS
     connection per peer carries every message; the pin is checked when it opens. Before, each
     message to each peer had its own connection and TLS handshake. C1 commit latency p50 607 to
     673 ms before and 325 to 392 ms after, three alternated runs each
     (docs/research/probes/peer-transport/). verification/test_p5_peer_transport.py.

 34. Two live copies that split the witnesses halt (open item O6). A request that two distinct
     witnesses refuse as conflicting_equal_sequence_advance raises DuplicateSignerDetected: the
     signer is quarantined and signs nothing more, and the node stops with exit code 4, the
     status flag duplicate_signer_halted and "DUPLICATE_SIGNER_HALT" on stdout. One refusal is
     not enough. Before, both copies repeated their requests for ever and signed nothing,
     silently. The refusals are the witnesses' answers over their pinned connections; only the
     error code of each witness's last answer to the exact request (key, height, seq, digest) is
     kept. verification/test_p5_duplicate_signer.py (real witnesses and a real node process).

 35. The start-up check counts one exact state at a time (owner's decision O1-32B,
     EXACT_TARGET; verify_continuity). The recorded state and the journalled request are
     separate targets, counted by equality of the whole tuple and never added together; a start
     needs three exact holders of one of them. The repair goes to at most one target, the
     journalled request first, that two witnesses already hold exactly, and only to witnesses
     holding an older state of the key. Before, a witness at either state counted toward one
     total and the recorded state was replayed. An undecided check raises ExactTargetWait with
     the diagnostic RECOVERY_WAIT_EXACT_TARGET (exact counts per target, silent witnesses, the
     journalled state), which the node logs on every retry and writes to its status file. Cost,
     also with one faulty witness: two witnesses at the recorded state, one at the journalled
     request and one silent now wait until a fourth answers, where the signer used to start.
     Not closed: two witnesses restored to exactly a stale state (open item O5), and a copy at
     the registration state whose exact state a stray registration puts back on two wiped
     witnesses. verification/test_p5_exact_target.py.

 36. A rollback-resistant anchor per witness (open item O5, owner's choice of 2026-11-26:
     docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md). Optional: a witness whose
     config names an anchor_path is anchored; every other witness, and the signers' handling of
     it, is unchanged (protocol 2). An anchored witness binds every write it acknowledges into its
     anchor first (WitnessAnchor: per key the counter of its newest write, height, seq and a state
     digest over the whole tuple), and decides and answers on the anchor; its database is a
     plaintext cache, and on start-up every row the anchor does not confirm is dropped
     (reconcile_witness_db). A key whose row is gone is answered from the anchor as an
     anchored-only receipt (height, seq, state digest), which a signer counts as an exact holder
     of a target iff the state digests are equal. A missing anchor stops the witness. Receipts
     are protocol 3: they sign the generation, the anchor counter, the state digest and an optional
     nonce, and a signer pins each anchored witness's generation. A witness that lost its anchor is
     re-enrolled under a new generation and a new key, holding nothing for the keys it must seed:
     it refuses them (anchor_unseeded, silence) until a signer brings nonce-bound signed answers
     from every other witness, all for one exact state (seed_unseeded, verify_seed_answers). What
     it addresses, as tested here and model-checked in WitnessAnchor.tla: two witnesses restored
     to exactly a stale copy's state and a stray registration refilling wiped witnesses (tested
     on real processes; model-checked complete in reduced models); witnesses that forget under
     two live copies (not tested here; model-checked complete only in the reduced model, without
     crash, resend or a fresh database; the full model is bounded, no violation in the states
     explored). What stays: the anchor is simulated here (a file the tests never restore; a TPM
     or HSM in deployment); two anchors of one witness set lost at once cannot be seeded. verification/test_p5_witness_anchor.py,
     formal/witness_fence/WitnessAnchor.tla.

 37. A whole witness round has one deadline, and the re-enrolment quiet period is timed on an
     elapsed-time clock (owner's decision of 2026-11-27; found by
     formal/witness_fence/WitnessRecoveryTime.tla, config rt_adv_spread4, with recovery off).
     Before, each exchange of a round had its own 1.5 s deadline from its own launch and the
     round's deadline was taken after the loop that launched them. So a process pause inside
     that loop spread one round's counted receipts without bound, and change 36's quiet period
     no longer separated a re-enrolled witness's old-generation receipts from its seeded ones:
     with a liar and a seeded re-enrolled witness, two copies of one key could both be backed at
     one sequence number (reproduced on real processes on 75d3d40). The quiet period also read
     wall time (enrolled_at plus 5 s against time.time()), so a forward clock step shortened it.
     Now:
       - _rpc_all sets one absolute deadline, witness_round_limit_s() (one exchange deadline
         plus WITNESS_ROUND_SLACK_S, 2.5 s, as the old round's deadline) on round_clock()
         (CLOCK_BOOTTIME: never stepped, slewed within CLOCK_RATE_ERROR, counting suspend),
         before it dispatches the first exchange. Nothing is dispatched after it, each exchange
         ends at it at the latest, and a reply read after it is no reply. A round that runs out
         backs nothing, and a journalled request stays pending, unchanged, for settle_pending.
       - A re-enrolled witness's quiet period (QuietPeriod) runs on time.monotonic() from the
         start of its process, starts again in full at every process start (elapsed time across
         a restart or reboot is unknown), and is recorded in the anchor (quiet_done) once it has
         run its whole length.
       - The start-up check (verify_continuity) is one decision with its own window,
         WITNESS_DECISION_LIMIT_S (4.0 s): every round and exchange it makes (first query,
         seeding, re-query, change-35 repair) ends by then, so a start never counts an answer
         from before a witness's re-enrolment together with one from after its seeding. Found in
         the contract review of the first change-37 commit (f381271): with only each round
         bounded, a pause between the first query and the repair let a start count both
         (StartupWindowTest). A check that runs out is undecided, not a mismatch.
       - check_timing_bounds, at import and at every round and start-up check, requires the window's length * (1 + CLOCK_RATE_ERROR)
         to be strictly below ANCHOR_REENROLL_QUIET_S * (1 - CLOCK_RATE_ERROR).
       - Owner's review of 9a4fed9: probe_round_clock picks CLOCK_BOOTTIME only if the OS has it
         and reading it works (ROUND_CLOCK_SUSPEND_AWARE); otherwise time.monotonic(), which may
         stop during a suspend. A client with any anchored endpoint, one in a mixed set included,
         refuses to run without the suspend-aware clock (SignerRejection); an unanchored set keeps
         the fallback. And verify_continuity checks its window once more before it returns either
         result: a check that finished after its window is undecided (WitnessShortfall), so a
         signer paused after its answers were in stays quarantined and undecided.
     Limits: rate errors beyond CLOCK_RATE_ERROR are outside the bound; a hypervisor pause is
     outside what CLOCK_BOOTTIME is known to count. The signatures of rpc_one, _exchange,
     _rpc_all and verify_continuity are unchanged; the round's deadline reaches each exchange's
     thread through a thread-local. verification/test_p5_round_deadline.py.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import ctypes
import ctypes.util
import ipaddress
import json
import math
import os
import queue
import random
import shutil
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# =============================================================================
# 1. PURE-PYTHON RFC 8032 Ed25519
# =============================================================================

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = pow(v, 3, _P)
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _I) % _P
    elif vx2 != u:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_B_POINT = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(s: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    q = _NEUTRAL
    cur = pt
    while s > 0:
        if s & 1:
            q = _point_add(q, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return q


def _point_encode(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    rx = (x * zi) % _P
    ry = (y * zi) % _P
    out = bytearray(ry.to_bytes(32, "little"))
    out[31] |= (rx & 1) << 7
    return bytes(out)


def _point_decode(enc: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(enc) != 32:
        return None
    val = int.from_bytes(enc, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def ed25519_public_key(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a_b = bytearray(h[:32])
    a_b[0] &= 248
    a_b[31] &= 63
    a_b[31] |= 64
    return _point_encode(_scalar_mult(int.from_bytes(a_b, "little"), _B_POINT))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a_b = bytearray(h[:32])
    a_b[0] &= 248
    a_b[31] &= 63
    a_b[31] |= 64
    a = int.from_bytes(a_b, "little")
    prefix = h[32:]
    pub = _point_encode(_scalar_mult(a, _B_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_enc = _point_encode(_scalar_mult(r, _B_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


_VERIFY_CACHE: Dict[Tuple[bytes, bytes, bytes], bool] = {}
_VERIFY_CACHE_MAX = 200_000


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Memoized RFC 8032 verification (pure function: same inputs, same result)."""
    key = (bytes(pub), bytes(msg), bytes(sig))
    hit = _VERIFY_CACHE.get(key)
    if hit is None:
        if len(_VERIFY_CACHE) >= _VERIFY_CACHE_MAX:
            _VERIFY_CACHE.clear()
        hit = _VERIFY_CACHE[key] = _ed25519_verify_uncached(pub, msg, sig)
    return hit


def _ed25519_verify_uncached(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    r_enc, s_enc = sig[:32], sig[32:]
    s = int.from_bytes(s_enc, "little")
    if s >= _L:
        return False
    a_pt = _point_decode(pub)
    r_pt = _point_decode(r_enc)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _L
    return _point_equal(_scalar_mult(s, _B_POINT), _point_add(r_pt, _scalar_mult(k, a_pt)))


class LibcryptoEd25519:
    """Change 31. Ed25519 by the system's OpenSSL libcrypto (EVP raw keys) through ctypes, so the
    signing key is used by OpenSSL's constant-time code and not by the variable-time pure-Python
    scalar multiplication above. Stdlib only: ctypes and the libcrypto the openssl CLI already
    needs. Signatures are deterministic (RFC 8032), so both backends give the same bytes; the
    loader checks that on RFC 8032 test 1 and refuses a library that differs."""

    NID_ED25519 = 1087
    RFC8032_T1 = ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065"
                  "224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

    def __init__(self, path: str) -> None:
        lib = ctypes.CDLL(path)
        vp, sz, cp = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
        for name, res, args in (
            ("EVP_PKEY_new_raw_private_key", vp, [ctypes.c_int, vp, cp, sz]),
            ("EVP_PKEY_new_raw_public_key", vp, [ctypes.c_int, vp, cp, sz]),
            ("EVP_PKEY_get_raw_public_key", ctypes.c_int, [vp, cp, ctypes.POINTER(sz)]),
            ("EVP_PKEY_free", None, [vp]),
            ("EVP_MD_CTX_new", vp, []),
            ("EVP_MD_CTX_free", None, [vp]),
            ("EVP_DigestSignInit", ctypes.c_int, [vp, vp, vp, vp, vp]),
            ("EVP_DigestSign", ctypes.c_int, [vp, cp, ctypes.POINTER(sz), cp, sz]),
            ("EVP_DigestVerifyInit", ctypes.c_int, [vp, vp, vp, vp, vp]),
            ("EVP_DigestVerify", ctypes.c_int, [vp, cp, sz, cp, sz]),
        ):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = res, args
        self._lib = lib
        seed, pub, sig = (bytes.fromhex(x) for x in self.RFC8032_T1)
        if self.public_key(seed) != pub or self.sign(seed, b"") != sig or not self.verify(pub, b"", sig):
            raise RuntimeError("libcrypto Ed25519 does not reproduce RFC 8032 test 1")

    def _private(self, seed: bytes) -> int:
        if len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        key = self._lib.EVP_PKEY_new_raw_private_key(self.NID_ED25519, None, bytes(seed), 32)
        if not key:
            raise RuntimeError("libcrypto refused the Ed25519 seed")
        return key

    def public_key(self, seed: bytes) -> bytes:
        key = self._private(seed)
        try:
            out, n = ctypes.create_string_buffer(32), ctypes.c_size_t(32)
            if self._lib.EVP_PKEY_get_raw_public_key(key, out, ctypes.byref(n)) != 1 or n.value != 32:
                raise RuntimeError("libcrypto gave no Ed25519 public key")
            return out.raw
        finally:
            self._lib.EVP_PKEY_free(key)

    def sign(self, seed: bytes, msg: bytes) -> bytes:
        key = self._private(seed)
        ctx = self._lib.EVP_MD_CTX_new()
        try:
            if not ctx or self._lib.EVP_DigestSignInit(ctx, None, None, None, key) != 1:
                raise RuntimeError("libcrypto Ed25519 sign init failed")
            out, n = ctypes.create_string_buffer(64), ctypes.c_size_t(64)
            if self._lib.EVP_DigestSign(ctx, out, ctypes.byref(n), bytes(msg), len(msg)) != 1 or n.value != 64:
                raise RuntimeError("libcrypto Ed25519 sign failed")
            return out.raw
        finally:
            if ctx:
                self._lib.EVP_MD_CTX_free(ctx)
            self._lib.EVP_PKEY_free(key)

    def verify(self, pub: bytes, msg: bytes, sig: bytes) -> bool:
        if len(pub) != 32 or len(sig) != 64:
            return False
        key = self._lib.EVP_PKEY_new_raw_public_key(self.NID_ED25519, None, bytes(pub), 32)
        if not key:
            return False
        ctx = self._lib.EVP_MD_CTX_new()
        try:
            if not ctx or self._lib.EVP_DigestVerifyInit(ctx, None, None, None, key) != 1:
                return False
            return self._lib.EVP_DigestVerify(ctx, bytes(sig), 64, bytes(msg), len(msg)) == 1
        finally:
            if ctx:
                self._lib.EVP_MD_CTX_free(ctx)
            self._lib.EVP_PKEY_free(key)


def _load_ed25519_backend() -> Tuple[str, Optional[LibcryptoEd25519]]:
    """Change 31. WOVEN_ED25519_BACKEND=python keeps the pure-Python code; =openssl requires
    libcrypto; unset uses libcrypto when it loads and passes its self-check, else pure Python."""
    want = os.environ.get("WOVEN_ED25519_BACKEND", "")
    if want not in ("", "openssl", "python"):
        raise RuntimeError(f"WOVEN_ED25519_BACKEND must be openssl or python, not {want!r}")
    if want == "python":
        return "python", None
    path = ctypes.util.find_library("crypto")
    try:
        if path is None:
            raise OSError("libcrypto not found")
        return "openssl", LibcryptoEd25519(path)
    except (OSError, AttributeError, RuntimeError):
        if want == "openssl":
            raise
        return "python", None


ED25519_BACKEND, _LIBCRYPTO = _load_ed25519_backend()


def ed25519_sign_any(seed: bytes, msg: bytes) -> bytes:
    """Change 31. Sign with the selected backend."""
    return _LIBCRYPTO.sign(seed, msg) if _LIBCRYPTO is not None else ed25519_sign(seed, msg)


def ed25519_verify_any(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Change 31. Verify with the selected backend."""
    return _LIBCRYPTO.verify(pub, msg, sig) if _LIBCRYPTO is not None else ed25519_verify(pub, msg, sig)


class Ed25519Keyring:
    def __init__(self, ids: Tuple[str, ...], domain_seed: str = "woven-p5-ed25519") -> None:
        self._seeds = {vid: hashlib.sha256(f"{domain_seed}:{vid}".encode()).digest() for vid in ids}
        self._pubs = {vid: (_LIBCRYPTO.public_key(s) if _LIBCRYPTO is not None else ed25519_public_key(s))
                      for vid, s in self._seeds.items()}

    def pub_hex(self, vid: str) -> str:
        return self._pubs[vid].hex()

    def sign_hex(self, vid: str, msg: bytes) -> str:
        return ed25519_sign_any(self._seeds[vid], msg).hex()

    def verify_hex(self, vid: str, msg: bytes, sig_hex: str) -> bool:
        if vid not in self._pubs:
            return False
        try:
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            return False
        return ed25519_verify_any(self._pubs[vid], msg, sig)


# =============================================================================
# 2. EPHEMERAL ECDSA P-256 PKI (PER-NODE PINNED mTLS IDENTITY)
# =============================================================================

def cert_pem_sha256(cert_path: Path) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))).hexdigest()


def _run_openssl(args: List[str]) -> None:
    proc = subprocess.run(["openssl", *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl failed: {proc.stderr.strip()}")


class MeshPKI:
    def __init__(self, pki_dir: Path, witness_ids: Tuple[str, ...], validator_ids: Tuple[str, ...]) -> None:
        if shutil.which("openssl") is None:
            raise RuntimeError("openssl CLI not found on PATH")
        self.dir = pki_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_key = self.dir / "ca.key"
        self.ca_crt = self.dir / "ca.crt"
        self.serial = self.dir / "ca.srl"

        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.ca_key)])
        ca_cfg = self.dir / "ca.cnf"
        ca_cfg.write_text(
            "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=WovenP5CA\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )
        _run_openssl([
            "req", "-x509", "-new", "-key", str(self.ca_key), "-sha256", "-days", "1",
            "-subj", "/CN=WovenP5CA", "-extensions", "v3_ca", "-config", str(ca_cfg), "-out", str(self.ca_crt),
        ])
        self.node_ext = self.dir / "node.ext"
        self.node_ext.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1\n",
            encoding="utf-8",
        )
        self.witness_certs = {w: self._issue(f"wit-{w}") for w in witness_ids}
        self.validator_certs = {v: self._issue(f"val-{v}") for v in validator_ids}

    def _issue(self, name: str) -> Tuple[Path, Path, str]:
        key, csr, crt = self.dir / f"{name}.key", self.dir / f"{name}.csr", self.dir / f"{name}.crt"
        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)])
        _run_openssl(["req", "-new", "-key", str(key), "-subj", f"/CN={name}", "-out", str(csr)])
        s_args = ["-CAserial", str(self.serial)] + ([] if self.serial.exists() else ["-CAcreateserial"])
        _run_openssl([
            "x509", "-req", "-in", str(csr), "-CA", str(self.ca_crt), "-CAkey", str(self.ca_key),
            *s_args, "-out", str(crt), "-days", "1", "-sha256", "-extfile", str(self.node_ext),
        ])
        return key, crt, cert_pem_sha256(crt)


# =============================================================================
# 3. CORE CONSENSUS TYPES & MULTI-EPOCH ROSTER POLICY
# =============================================================================

class Sentinel:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name

    def to_json(self) -> str:
        return self.name


NIL = Sentinel("Nil")
LOCKED_UNKNOWN = Sentinel("LockedUnknown")


class SignerRejection(RuntimeError):
    pass


class WitnessShortfall(SignerRejection):
    """Change 16: fewer witnesses than the threshold attested. Nothing was signed, and the same
    request may be made again; the node loop retries instead of exiting or halting."""


class DuplicateSignerDetected(WitnessShortfall):
    """Change 34 (O6): two distinct witnesses refused this signer's pending request because each
    holds another operation under the same sequence number. Only another live copy of the key
    can have put it there, so the signer halts: it is quarantined and signs nothing more. It is
    a WitnessShortfall so that every caller that already handles a request the witnesses did not
    back handles this one too; the node then sees duplicate_detected and stops."""


class ExactTargetWait(WitnessShortfall):
    """Change 35 (O1-32B): the start-up check is undecided. It carries the diagnostic
    RECOVERY_WAIT_EXACT_TARGET, logged on every retry, so an operator can tell one silent
    witness from an irreconcilable set: held_targets maps each eligible target (its full state
    tuple without the key, as canonical JSON) to the number of witnesses that hold it exactly,
    zero included; silent_witnesses counts the witnesses with no usable answer; journalled_state
    is the journalled request, or None. It grants nothing: no wait and no timeout starts a signer."""

    def __init__(self, held_targets: Dict[str, int], silent_witnesses: int,
                 journalled_state: Optional[List[Any]]) -> None:
        super().__init__(f"start-up check undecided (exact target): held {held_targets}, "
                         f"{silent_witnesses} witnesses silent")
        self.diagnostic: Dict[str, Any] = {"event": "RECOVERY_WAIT_EXACT_TARGET", "held_targets": held_targets,
                                           "silent_witnesses": silent_witnesses,
                                           "journalled_state": journalled_state}


class RegistrationRefused(SignerRejection):
    """Change 30: a witness holds a history for a key that a fresh database tried to register.
    Final: the signer is quarantined and nothing was written to any witness."""


class QuarantineHalt(RuntimeError):
    pass


def canonical_json(obj: Any) -> bytes:
    def _default(x: Any) -> Any:
        if isinstance(x, Sentinel):
            return x.to_json()
        raise TypeError(f"Non-serializable: {type(x)}")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=_default).encode("utf-8")


@dataclass(frozen=True)
class Roster:
    domain: str
    epoch: int
    warp: Tuple[str, ...]
    weft: Tuple[str, ...]

    @property
    def fw(self) -> int:
        return (len(self.warp) - 1) // 3

    @property
    def fe(self) -> int:
        return (len(self.weft) - 1) // 3

    @property
    def qw(self) -> int:
        return len(self.warp) - self.fw

    @property
    def qe(self) -> int:
        return len(self.weft) - self.fe

    @property
    def all_validators(self) -> Tuple[str, ...]:
        return self.warp + self.weft

    def scheduled_proposer(self, height: int, round_num: int) -> str:
        v = self.all_validators
        return v[(height + round_num) % len(v)]

    def is_quorum(self, signers: Set[str]) -> bool:
        return len(signers & set(self.warp)) >= self.qw and len(signers & set(self.weft)) >= self.qe

    def has_honest_member(self, signers: Set[str]) -> bool:
        """Weak certificate: more than fW Warp or more than fE Weft signers, so at
        least one signer is honest under the per-axis fault bounds."""
        return len(signers & set(self.warp)) > self.fw or len(signers & set(self.weft)) > self.fe

    def to_dict(self) -> Dict[str, Any]:
        return {"domain": self.domain, "epoch": self.epoch, "warp": list(self.warp), "weft": list(self.weft)}

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Roster":
        return Roster(d["domain"], int(d["epoch"]), tuple(d["warp"]), tuple(d["weft"]))


@dataclass(frozen=True)
class SignedVote:
    domain: str
    epoch: int
    height: int
    round_num: int
    kind: str
    value: str
    signer: str
    sig_hex: str

    def body_bytes(self) -> bytes:
        return canonical_json({
            "type": "VOTE", "domain": self.domain, "epoch": self.epoch,
            "height": self.height, "round": self.round_num,
            "kind": self.kind, "value": self.value, "signer": self.signer,
        })

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "SignedVote":
        return SignedVote(**d)


@dataclass(frozen=True)
class QuorumCert:
    domain: str
    epoch: int
    height: int
    round_num: int
    kind: str
    value: str
    votes: Tuple[SignedVote, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain, "epoch": self.epoch, "height": self.height,
            "round": self.round_num, "kind": self.kind, "value": self.value,
            "votes": [v.to_dict() for v in self.votes],
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "QuorumCert":
        return QuorumCert(
            d["domain"], int(d["epoch"]), int(d["height"]), int(d["round"]),
            d["kind"], d["value"], tuple(SignedVote.from_dict(v) for v in d["votes"]),
        )


@dataclass(frozen=True)
class SignedProposal:
    domain: str
    epoch: int
    height: int
    round_num: int
    value: str
    valid_round: int
    proof_qc: Optional[QuorumCert]
    proposer: str
    sig_hex: str

    def body_bytes(self) -> bytes:
        return canonical_json({
            "type": "PROPOSAL", "domain": self.domain, "epoch": self.epoch,
            "height": self.height, "round": self.round_num,
            "value": self.value, "valid_round": self.valid_round,
            "proof_qc_hash": hashlib.sha256(canonical_json(self.proof_qc.to_dict())).hexdigest()
            if self.proof_qc is not None else None,
            "proposer": self.proposer,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain, "epoch": self.epoch, "height": self.height,
            "round_num": self.round_num, "value": self.value, "valid_round": self.valid_round,
            "proof_qc": self.proof_qc.to_dict() if self.proof_qc else None,
            "proposer": self.proposer, "sig_hex": self.sig_hex,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "SignedProposal":
        return SignedProposal(
            d["domain"], int(d["epoch"]), int(d["height"]), int(d["round_num"]),
            d["value"], int(d["valid_round"]),
            QuorumCert.from_dict(d["proof_qc"]) if d["proof_qc"] else None,
            d["proposer"], d["sig_hex"],
        )


@dataclass(frozen=True)
class TimeoutEvidence:
    round_num: int
    step: str
    observed_mono_s: float


TIMEOUT_BACKOFF = 0.5


def round_timeout(base_s: float, round_num: int) -> float:
    """Per-step timeout for a round; grows linearly so a round eventually outlasts any delay."""
    if round_num < 0:
        raise ValueError(f"round must be >= 0, got {round_num}")
    return base_s * (1.0 + TIMEOUT_BACKOFF * round_num)


def cantelli_k(eps: float) -> float:
    """Change 29. Cantelli's inequality: P(X - mu >= k * sigma) <= 1 / (1 + k^2) for any X with
    mean mu and deviation sigma. This k makes the right side eps."""
    if not 0.0 < eps < 1.0:
        raise ValueError(f"eps must be in (0, 1), got {eps}")
    return math.sqrt((1.0 - eps) / eps)


class AdaptiveTimeoutEstimator:
    """Change 29. Exponentially weighted mean and variance of step delays per channel; the base
    timeout is the largest mu + k * sigma, k = cantelli_k(eps / channels), capped at ceiling_s.
    The floor is not here: the signer applies it (MultiHeightDurableSigner.set_timeout_base)."""

    CHANNELS = ("PROPOSAL", "WARP", "WEFT")

    def __init__(self, initial_s: float, ceiling_s: float, eps: float = 0.05,
                 alpha: float = 0.125, warmup: int = 4) -> None:
        if not (math.isfinite(initial_s) and initial_s > 0.0):
            raise ValueError(f"initial_s must be positive, got {initial_s}")
        if not (math.isfinite(ceiling_s) and ceiling_s >= initial_s):
            raise ValueError(f"ceiling_s must be at least initial_s, got {ceiling_s}")
        if not 0.0 < alpha <= 1.0:
            raise ValueError(f"alpha must be in (0, 1], got {alpha}")
        if warmup < 1:
            raise ValueError(f"warmup must be at least 1, got {warmup}")
        self.initial_s = float(initial_s)
        self.ceiling_s = float(ceiling_s)
        self.alpha = float(alpha)
        self.warmup = int(warmup)
        self.k = cantelli_k(eps / len(self.CHANNELS))
        self._mu: Dict[str, float] = {c: 0.0 for c in self.CHANNELS}
        self._var: Dict[str, float] = {c: 0.0 for c in self.CHANNELS}
        self._n: Dict[str, int] = {c: 0 for c in self.CHANNELS}

    def observe(self, channel: str, sample_s: float) -> None:
        if channel not in self._n:
            raise ValueError(f"unknown channel {channel!r}")
        x = float(sample_s)
        if not math.isfinite(x):
            raise ValueError(f"sample must be finite, got {sample_s}")
        x = max(0.0, x)
        if self._n[channel] == 0:
            self._mu[channel], self._var[channel] = x, 0.0
        else:
            d = x - self._mu[channel]
            inc = self.alpha * d
            self._mu[channel] += inc
            self._var[channel] = (1.0 - self.alpha) * (self._var[channel] + d * inc)
        self._n[channel] += 1

    def bound(self, channel: str) -> Optional[float]:
        """mu + k * sigma for one channel, or None before its first sample."""
        if self._n[channel] == 0:
            return None
        return self._mu[channel] + self.k * math.sqrt(self._var[channel])

    def base_s(self) -> float:
        if any(n < self.warmup for n in self._n.values()):
            return self.initial_s
        return min(self.ceiling_s, max(b for b in (self.bound(c) for c in self.CHANNELS) if b is not None))


def injected_delay_s(spec: Dict[str, Any], sender_axis: Optional[str], receiver_axis: Optional[str],
                     elapsed_s: float, u: float) -> float:
    """Change 29 (harness only). One-way delay for a received peer message, in seconds:
    intra_ms between validators of one axis, cross_ms otherwise (an unknown axis counts as the
    other axis), times the factor of the last step in spec["steps"] ([after_s, factor] pairs)
    whose after_s has passed, plus jitter_ms * (2u - 1), never below zero. u is in [0, 1)."""
    if not 0.0 <= u < 1.0:
        raise ValueError(f"u must be in [0, 1), got {u}")
    same = sender_axis is not None and sender_axis == receiver_axis
    base_ms = float(spec.get("intra_ms", 0.0) if same else spec.get("cross_ms", 0.0))
    factor = 1.0
    for after_s, f in sorted((float(a), float(b)) for a, b in spec.get("steps", [])):
        if elapsed_s >= after_s:
            factor = f
    ms = base_ms * factor + float(spec.get("jitter_ms", 0.0)) * (2.0 * u - 1.0)
    return max(0.0, ms) / 1000.0


def skip_target_round(cur_round: int, round_signers: Dict[int, Set[str]], roster: Roster) -> Optional[int]:
    """Highest round above cur_round whose signers form a weak certificate, else None."""
    members = set(roster.all_validators)
    rounds = [r for r, s in round_signers.items() if r > cur_round and roster.has_honest_member(set(s) & members)]
    return max(rounds, default=None)


FULL_CERT_EVERY = 10


def cert_heights_due(cert_heights: List[int], tick: int, full_every: int) -> List[int]:
    """Commit-certificate heights to rebroadcast on this tick: the newest every tick,
    all of them every full_every ticks (so nodes more than one height behind catch up)."""
    if full_every < 1:
        raise ValueError(f"full_every must be >= 1, got {full_every}")
    if not cert_heights:
        return []
    return sorted(cert_heights) if tick % full_every == 0 else [max(cert_heights)]


VOTE_KINDS = ("PREVOTE", "PRECOMMIT")
# Changes 12 and 14. A proposal value an honest validator votes for becomes its lock value,
# which every witness must be able to store, so both ends use one limit: UTF-8 text of at
# most this many bytes. Bytes, not characters: a character can be 4 bytes of UTF-8 and 12 of
# JSON, and a certificate carries the value once per vote.
MAX_PROPOSAL_VALUE_LEN = 4096


def utf8_len(text: str) -> Optional[int]:
    """Bytes of text as UTF-8, or None if it cannot be encoded (an unpaired surrogate)."""
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return None


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def vote_fits_certificate(v: "SignedVote", rosters: Dict[int, "Roster"]) -> bool:
    """Change 13. True if a vote (whose signature is checked separately) could stand in a
    certificate: every field has its type, the kind is PREVOTE or PRECOMMIT, the epoch is
    pinned, the domain is that roster's and the signer is on it. A node assembles a
    certificate from every vote it stored for a (epoch, height, round, value), and one vote
    that fails verification spoils the whole certificate, so a vote that does not fit is
    never stored."""
    if not (isinstance(v.domain, str) and isinstance(v.kind, str) and isinstance(v.value, str)
            and isinstance(v.signer, str) and isinstance(v.sig_hex, str)
            and _is_int(v.epoch) and _is_int(v.height) and _is_int(v.round_num)):
        return False
    roster = rosters.get(v.epoch)
    return (roster is not None and v.kind in VOTE_KINDS and v.value != "" and v.height >= 0 and v.round_num >= 0
            and v.domain == roster.domain and v.signer in roster.all_validators)


def choose_proposal(
    scheduled_value: str, cur_round: int, locked_val: Any, cert: Optional["QuorumCert"],
) -> Tuple[str, int, Optional["QuorumCert"]]:
    """Changes 10 and 11. (value, valid_round, proof) for an honest proposer in cur_round.
    cert is the newest prevote certificate the node knows for the height: the one behind its
    own lock, or a newer one relayed to it. If it is from an earlier round, its value is
    proposed with the certificate as proof, so every validator locked in that round or
    before may vote for it. Otherwise the proposer's own locked value, else the scheduled
    value, goes out without proof."""
    if cert is not None and 0 <= cert.round_num < cur_round:
        return cert.value, cert.round_num, cert
    if locked_val is not NIL and locked_val is not LOCKED_UNKNOWN:
        return str(locked_val), -1, None
    return scheduled_value, -1, None


def next_epoch_from_value(value: str, cur_epoch: int) -> int:
    """Deterministic block -> NextEpoch[v] mapping matching WovenP2_MultiHeightEpoch.tla."""
    if "|next_epoch=" in value:
        return int(value.split("|next_epoch=", 1)[1])
    return cur_epoch


# =============================================================================
# 4. PINNED mTLS WITNESS DAEMON (CLIENT-PIN -> KEY_ID AUTHORIZATION)
# =============================================================================

WITNESS_SCHEMA = """
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS watermarks (
    key_id      TEXT PRIMARY KEY,
    height      INTEGER NOT NULL,
    max_seq     INTEGER NOT NULL,
    max_round   INTEGER NOT NULL,
    lock_round  INTEGER NOT NULL,
    lock_val    TEXT NOT NULL,
    op_digest   TEXT NOT NULL
);
"""

WITNESS_PROTOCOL = 2      # change 24: a request and its receipt name the exact operation by digest
WITNESS_PROTOCOL_ANCHORED = 3      # change 36: an anchored witness's receipts (generation, counter, state digest, nonce)

# Change 36: an anchored witness's own tables. anchor_binding: the anchor counter a row was written
# under. anchor_intent: a write that may have reached the anchor but not yet the row.
ANCHORED_WITNESS_SCHEMA = """
CREATE TABLE IF NOT EXISTS anchor_binding (
    key_id  TEXT PRIMARY KEY,
    ctr     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS anchor_intent (
    key_id      TEXT PRIMARY KEY,
    ctr         INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    max_seq     INTEGER NOT NULL,
    max_round   INTEGER NOT NULL,
    lock_round  INTEGER NOT NULL,
    lock_val    TEXT NOT NULL,
    op_digest   TEXT NOT NULL
);
"""


def vote_digest(body: bytes) -> str:
    """Change 24. What a witness is asked to back when the request is for a vote: a digest of
    the exact bytes that will be signed (domain, epoch, height, round, kind, value, signer)."""
    return hashlib.sha256(b"woven.p5.witness.v2|VOTE|" + body).hexdigest()


def advance_digest(domain: str, epoch: int, height: int, value: str, next_epoch: int, validator: str) -> str:
    """Change 24. The same for a height advance: the height left, what was committed there and
    the epoch that follows. The round and the certificate are left out: two certificates for
    one value are the same advance."""
    return hashlib.sha256(b"woven.p5.witness.v2|HEIGHT|" + canonical_json({
        "domain": domain, "epoch": epoch, "height": height, "value": value,
        "next_epoch": next_epoch, "validator": validator})).hexdigest()


def registration_digest(validator: str) -> str:
    """Change 30. What a witness holds for a key registered at bootstrap and not yet used: the
    watermark (height 0, seq 0, no rounds, lock Nil) under this digest. No operation has seq 0,
    and the prefix differs from every operation digest's."""
    return hashlib.sha256(b"woven.p5.witness.v2|REGISTER|" + canonical_json({"validator": validator})).hexdigest()


def open_witness_db(path: str, anchored: bool = False) -> sqlite3.Connection:
    """A witness's database. One written before change 24 has no operation digest and is
    refused: there is no migration, and guessing a digest would attest what was never asked.
    Change 36: an anchored witness's database also holds, per key, the anchor counter its row is
    bound to, and the intent of a write in progress."""
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    conn.executescript(WITNESS_SCHEMA)
    if anchored:
        conn.executescript(ANCHORED_WITNESS_SCHEMA)
    if "op_digest" not in [row[1] for row in conn.execute("PRAGMA table_info(watermarks)")]:
        conn.close()
        raise RuntimeError("witness database predates witness protocol 2 (no op_digest column): refused, no migration")
    return conn


SQLITE_INT_LIMIT = 2 ** 63
WITNESS_LOCK_VAL_MAX = MAX_PROPOSAL_VALUE_LEN


def witness_request_storable(h: Any, seq: Any, mr: Any, lr: Any, lv: Any, digest: Any) -> bool:
    """Change 14. True if the fields of an ADVANCE request can be stored: height and seq are
    integers from 0, the two rounds integers from -1, all below SQLite's 2^63, and the lock
    value is non-empty UTF-8 text of at most WITNESS_LOCK_VAL_MAX bytes. Change 24: the
    operation digest is 64 lower-case hex digits."""
    if not (all(_is_int(x) for x in (h, seq, mr, lr)) and isinstance(lv, str)):
        return False
    if not (isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
        return False
    if not (0 <= h < SQLITE_INT_LIMIT and 0 <= seq < SQLITE_INT_LIMIT
            and -1 <= mr < SQLITE_INT_LIMIT and -1 <= lr < SQLITE_INT_LIMIT):
        return False
    lv_bytes = utf8_len(lv)
    return lv_bytes is not None and 0 < lv_bytes <= WITNESS_LOCK_VAL_MAX


def witness_store_advance(
    conn: sqlite3.Connection, db_lock: threading.Lock, kid: str, h: int, seq: int, mr: int, lr: int, lv: str,
    digest: str,
) -> Optional[str]:
    """Change 14. Store an ADVANCE watermark; None on success, else the error to report. The
    daemon's one connection serves every validator, so whatever a statement raises, the
    transaction is rolled back before the lock is released. Change 24: the watermark names
    the operation it was asked for, by digest."""
    with db_lock:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            row = cur.execute(
                "SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks WHERE key_id=?", (kid,)
            ).fetchone()
            # Change 20: neither the height nor the sequence number may go down. (Earlier the pair
            # was compared height first, so a higher height excused any sequence number.)
            if row is not None and (h < row[0] or seq < row[1]):
                cur.execute("ROLLBACK")
                return "monotonic_regression"
            if row is not None and (h, seq) == (row[0], row[1]):
                # Change 17 (F1): an equal (height, seq) is a replay only if nothing else differs.
                # Change 24: "nothing else" includes the operation, so one sequence number
                # stands for one vote (or one advance) and for no other.
                cur.execute("ROLLBACK")
                same = (mr, lr, lv, digest) == (row[2], row[3], row[4], row[5])
                return None if same else "conflicting_equal_sequence_advance"
            cur.execute(
                "INSERT OR REPLACE INTO watermarks "
                "(key_id, height, max_seq, max_round, lock_round, lock_val, op_digest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)", (kid, h, seq, mr, lr, lv, digest),
            )
            cur.execute("COMMIT")
            return None
        except Exception:
            if conn.in_transaction:
                cur.execute("ROLLBACK")
            return "storage_error"


# ---- Change 36: the witness anchor (open item O5) ------------------------------------------

ANCHOR_FORMAT = 1
ANCHOR_SEED_NONCE_TTL_S = 30.0          # a seeding challenge is good for one attempt within this time
# A re-enrolled witness takes no seed until this long has passed. A signer counts receipts only
# within one round (change 37: WITNESS_ROUND_LIMIT_S from before its first exchange), so no round
# can hold a receipt from the witness's old generation together with one given after it is seeded.
# Found by WitnessAnchor.tla (results/an1_liar_replace.no-quiet.out): without it, a copy holding an
# old receipt, a lying witness and the seeded witness backed two operations at one seq.
# Change 37: the period is timed by QuietPeriod on the witness's elapsed-time clock from the
# start of its process, never on wall time, and starts again in full whenever the process starts
# again, until it has once run its whole length (then recorded in the anchor, quiet_done).
# check_timing_bounds below enforces WITNESS_ROUND_LIMIT_S * (1 + e) < ANCHOR_REENROLL_QUIET_S * (1 - e).
ANCHOR_REENROLL_QUIET_S = 5.0
NOTHING_STATE = (0, 0, -1, -1, "Nil", "")
_HEX_DIGITS = frozenset("0123456789abcdef")


def _is_hex64(x: Any) -> bool:
    return isinstance(x, str) and len(x) == 64 and all(c in _HEX_DIGITS for c in x)


class AnchorError(RuntimeError):
    """Change 36. An anchor that is missing, foreign, malformed or asked to go back."""


def witness_state_digest(kid: Any, h: Any, seq: Any, mr: Any, lr: Any, lv: Any, digest: Any) -> str:
    """Change 36. SHA-256, under a versioned prefix, of the whole state tuple a witness holds for
    a key (key, height, seq, max round, lock round, lock value, operation digest). Two states are
    the same state iff their digests are equal."""
    return hashlib.sha256(b"woven.p5.witness.state.v1|" + canonical_json([kid, h, seq, mr, lr, lv, digest])).hexdigest()


class WitnessAnchor:
    """Change 36. A witness's anchor: what its database must never be allowed to fall behind.

    Per key, the anchor counter of the key's newest acknowledged write, its height and seq and its
    state digest; the counter rises by one with every write, whatever the key. In deployment this
    is a TPM 2.0 NV counter with an NV index, or an HSM. Here it is a file in a directory of its
    own, written atomically (temporary file, fsync, rename, directory fsync); that a restore of
    the witness cannot roll it back is the trust assumption. It is never created over an existing
    one and never reset: a missing anchor is a lost anchor, which only a re-enrollment (a new
    generation and a new witness key) replaces. A re-enrolled anchor lists the keys that existed
    (seed_required); the witness holds nothing it may answer for them until each is seeded."""

    def __init__(self, path: Path, doc: Dict[str, Any]) -> None:
        self.path = Path(path)
        self._doc = doc
        self._lock = threading.Lock()

    @staticmethod
    def _check(doc: Any, witness_id: str, generation: int) -> None:
        if not isinstance(doc, dict) or doc.get("anchor") != ANCHOR_FORMAT:
            raise AnchorError("anchor format unknown")
        if doc.get("witness_id") != witness_id:
            raise AnchorError(f"anchor belongs to {doc.get('witness_id')!r}, not {witness_id!r}")
        if not _is_int(doc.get("generation")) or doc["generation"] != generation:
            raise AnchorError(f"anchor generation {doc.get('generation')!r}, configured {generation}")
        if doc.get("origin") not in ("fresh", "reenrolled"):
            raise AnchorError("anchor origin unknown")
        enrolled = doc.get("enrolled_at")
        if isinstance(enrolled, bool) or not isinstance(enrolled, (int, float)) or not math.isfinite(enrolled):
            raise AnchorError("anchor enrolment time malformed")
        if not isinstance(doc.get("quiet_done", False), bool):
            raise AnchorError("anchor quiet_done malformed")                  # change 37
        counter, keys, need = doc.get("counter"), doc.get("keys"), doc.get("seed_required")
        if not _is_int(counter) or counter < 0 or not isinstance(keys, dict) or not isinstance(need, list):
            raise AnchorError("anchor malformed")
        if not all(isinstance(k, str) for k in need) or len(set(need)) != len(need) or set(need) & set(keys):
            raise AnchorError("anchor seed list malformed")
        seen: Set[int] = set()
        for kid, rec in keys.items():
            if not (isinstance(kid, str) and isinstance(rec, dict) and set(rec) == {"c", "h", "seq", "sd"}
                    and all(_is_int(rec[f]) for f in ("c", "h", "seq")) and _is_hex64(rec["sd"])):
                raise AnchorError(f"anchor record for {kid!r} malformed")
            if not (1 <= rec["c"] <= counter) or rec["c"] in seen or rec["h"] < 0 or rec["seq"] < 0:
                raise AnchorError(f"anchor record for {kid!r} disagrees with the counter")
            seen.add(rec["c"])

    @staticmethod
    def _write(path: Path, doc: Dict[str, Any], committed: Optional[Callable[[], None]] = None) -> None:
        """Write doc in place of the anchor. The rename is the commit point: `committed` runs
        right after it, before the directory is synced, so a failure there leaves the caller
        agreeing with the file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(canonical_json(doc))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        if committed is not None:
            committed()
        dfd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    @classmethod
    def create(cls, path: Any, witness_id: str, generation: int, origin: str = "fresh",
               seed_required: Tuple[str, ...] = ()) -> "WitnessAnchor":
        path = Path(path)
        if path.exists():
            raise AnchorError(f"anchor {path} exists: an anchor is never overwritten")
        doc = {"anchor": ANCHOR_FORMAT, "witness_id": witness_id, "generation": generation, "origin": origin,
               "enrolled_at": time.time(), "counter": 0, "seed_required": sorted(set(seed_required)), "keys": {}}
        cls._check(doc, witness_id, generation)
        cls._write(path, doc)
        return cls(path, doc)

    @classmethod
    def open(cls, path: Any, witness_id: str, generation: int) -> "WitnessAnchor":
        path = Path(path)
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raise AnchorError(f"no anchor at {path}: a lost anchor needs re-enrollment, never a reset") from None
        except OSError as exc:
            raise AnchorError(f"anchor {path} unreadable: {exc}") from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise AnchorError(f"anchor {path} is not JSON") from None
        cls._check(doc, witness_id, generation)
        return cls(path, doc)

    @property
    def witness_id(self) -> str:
        return str(self._doc["witness_id"])

    @property
    def generation(self) -> int:
        return int(self._doc["generation"])

    @property
    def origin(self) -> str:
        return str(self._doc["origin"])

    @property
    def counter(self) -> int:
        return int(self._doc["counter"])

    def keys(self) -> List[str]:
        return list(self._doc["keys"])

    def record(self, kid: str) -> Optional[Dict[str, Any]]:
        rec = self._doc["keys"].get(kid)
        return None if rec is None else dict(rec)

    def needs_seed(self, kid: str) -> bool:
        return kid in self._doc["seed_required"] and kid not in self._doc["keys"]

    @property
    def quiet_done(self) -> bool:
        """Change 37. Whether a re-enrolled witness has once kept its whole quiet period (a fresh
        anchor needs none). Before change 37 the period ended at enrolled_at plus
        ANCHOR_REENROLL_QUIET_S on wall time, which a forward clock step shortened."""
        return self.origin != "reenrolled" or bool(self._doc.get("quiet_done", False))

    def mark_quiet_done(self) -> None:
        """Change 37. Record that the quiet period has once run its whole length."""
        with self._lock:
            if self._doc.get("quiet_done"):
                return
            doc = json.loads(json.dumps(self._doc))
            doc["quiet_done"] = True
            self._write(self.path, doc, committed=lambda: setattr(self, "_doc", doc))

    def advance(self, kid: str, h: int, seq: int, sd: str) -> int:
        """Bind a new state of `kid`; returns its counter. It only goes forward: a state not ahead
        of the key's record (height and seq each no lower, not both equal) is refused."""
        if not (isinstance(kid, str) and _is_int(h) and _is_int(seq) and h >= 0 and seq >= 0 and _is_hex64(sd)):
            raise AnchorError("anchor advance malformed")
        with self._lock:
            rec = self._doc["keys"].get(kid)
            if rec is not None and (h < rec["h"] or seq < rec["seq"] or (h, seq) == (rec["h"], rec["seq"])):
                raise AnchorError(f"anchor for {kid!r} never goes back or repeats a sequence number")
            doc = json.loads(json.dumps(self._doc))
            c = doc["counter"] + 1
            doc["counter"] = c
            doc["keys"][kid] = {"c": c, "h": h, "seq": seq, "sd": sd}
            if kid in doc["seed_required"]:
                doc["seed_required"].remove(kid)
            self._write(self.path, doc, committed=lambda: setattr(self, "_doc", doc))
            return c


class QuietPeriod:
    """Change 37. A re-enrolled witness's quiet period, timed on time.monotonic() from the start of
    the witness process. That is CLOCK_MONOTONIC on Linux: it never steps (wall-clock and NTP
    steps do not move it), NTP slews it by at most 500 ppm (CLOCK_RATE_ERROR allows twice that),
    it stops while the host is suspended (so the period only grows in real time), and it starts
    again at every reboot. Elapsed time across a restart cannot be known, so every process start
    of a witness whose anchor has not recorded quiet_done begins the whole period again; once it
    has run its whole length the anchor records it and later starts need none."""

    def __init__(self, anchor: Optional[WitnessAnchor], clock: Callable[[], float] = time.monotonic) -> None:
        self._anchor, self._clock = anchor, clock
        self._start = clock()

    def active(self) -> bool:
        a = self._anchor
        if a is None or a.quiet_done:
            return False
        if self._clock() - self._start < ANCHOR_REENROLL_QUIET_S:
            return True
        try:
            a.mark_quiet_done()
        except (AnchorError, OSError):
            pass                                  # not recorded: the next process start keeps a whole period again
        return False


_ROW_FIELDS = "height, max_seq, max_round, lock_round, lock_val, op_digest"


def _anchored_put_row(cur: sqlite3.Cursor, kid: str, t: Tuple[Any, ...], c: int) -> None:
    cur.execute(f"INSERT OR REPLACE INTO watermarks (key_id, {_ROW_FIELDS}) VALUES (?, ?, ?, ?, ?, ?, ?)", (kid,) + tuple(t))
    cur.execute("INSERT OR REPLACE INTO anchor_binding (key_id, ctr) VALUES (?, ?)", (kid, c))


def _anchored_row_ok(cur: sqlite3.Cursor, kid: str, rec: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    row = cur.execute(f"SELECT {_ROW_FIELDS} FROM watermarks WHERE key_id=?", (kid,)).fetchone()
    b = cur.execute("SELECT ctr FROM anchor_binding WHERE key_id=?", (kid,)).fetchone()
    if (row is not None and b is not None and b[0] == rec["c"] and (row[0], row[1]) == (rec["h"], rec["seq"])
            and witness_state_digest(kid, *row) == rec["sd"]):
        return tuple(row)
    return None


def reconcile_witness_db(conn: sqlite3.Connection, anchor: WitnessAnchor) -> Dict[str, str]:
    """Change 36. At start-up, make the database agree with the anchor, which is the authority.
    Per key: an intent the anchor bound is completed ("promoted"); every other intent was never
    bound and never acknowledged, and is dropped. A row whose counter and state digest equal the
    anchor's is kept ("ok"); any other row (restored, tampered, half-written) is deleted, and the
    key is answered from the anchor until its plaintext comes back ("plaintext_lost"). A row for a
    key the anchor never held is deleted ("dropped_unanchored")."""
    status: Dict[str, str] = {}
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        for r in cur.execute(f"SELECT key_id, ctr, {_ROW_FIELDS} FROM anchor_intent").fetchall():
            kid, c, t = r[0], r[1], tuple(r[2:])
            rec = anchor.record(kid)
            if (rec is not None and c == rec["c"] and (t[0], t[1]) == (rec["h"], rec["seq"])
                    and witness_state_digest(kid, *t) == rec["sd"]):
                _anchored_put_row(cur, kid, t, c)
                status[kid] = "promoted"
        cur.execute("DELETE FROM anchor_intent")
        in_db = {r[0] for r in cur.execute("SELECT key_id FROM watermarks").fetchall()}
        in_db |= {r[0] for r in cur.execute("SELECT key_id FROM anchor_binding").fetchall()}
        for kid in sorted(in_db | set(anchor.keys())):
            if kid in status:
                continue
            rec = anchor.record(kid)
            if rec is not None and _anchored_row_ok(cur, kid, rec) is not None:
                status[kid] = "ok"
                continue
            cur.execute("DELETE FROM watermarks WHERE key_id=?", (kid,))
            cur.execute("DELETE FROM anchor_binding WHERE key_id=?", (kid,))
            status[kid] = "plaintext_lost" if rec is not None else "dropped_unanchored"
        cur.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            cur.execute("ROLLBACK")
        raise
    return status


def anchored_state(conn: sqlite3.Connection, db_lock: threading.Lock, anchor: WitnessAnchor, kid: str) -> Dict[str, Any]:
    """Change 36. What an anchored witness holds for a key, read from the anchor: "unseeded" (a
    re-enrolled witness's key, never answered), "nothing", "full" (the row agrees with the anchor:
    the plaintext tuple) or "anchored_only" (height, seq and state digest, the row being gone)."""
    with db_lock:
        rec = anchor.record(kid)
        if rec is None:
            return {"kind": "unseeded"} if anchor.needs_seed(kid) else {"kind": "nothing"}
        base = {"h": rec["h"], "seq": rec["seq"], "sd": rec["sd"], "c": rec["c"]}
        t = _anchored_row_ok(conn.cursor(), kid, rec)
        return {"kind": "full", "tuple": t, **base} if t is not None else {"kind": "anchored_only", **base}


def _anchored_write_new(conn: sqlite3.Connection, anchor: WitnessAnchor, kid: str, t: Tuple[Any, ...], sd: str) -> Tuple[Optional[str], int]:
    """The write path of a new state (caller holds the database lock): intent, anchor, row. A
    receipt is signed only after this returns without an error, so none precedes its anchor."""
    cur = conn.cursor()
    try:
        cur.execute("BEGIN IMMEDIATE")
        cur.execute(f"INSERT OR REPLACE INTO anchor_intent (key_id, ctr, {_ROW_FIELDS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (kid, anchor.counter + 1) + tuple(t))
        cur.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            cur.execute("ROLLBACK")
        return "storage_error", 0
    try:
        c = anchor.advance(kid, t[0], t[1], sd)
    except (AnchorError, OSError, ValueError):
        return "anchor_error", 0
    try:
        cur.execute("BEGIN IMMEDIATE")
        _anchored_put_row(cur, kid, t, c)
        cur.execute("DELETE FROM anchor_intent WHERE key_id=?", (kid,))
        cur.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            cur.execute("ROLLBACK")
        return "storage_error", c                    # bound but not cached: answered anchored-only until reconciled
    return None, c


def anchored_store_advance(
    conn: sqlite3.Connection, db_lock: threading.Lock, anchor: WitnessAnchor, kid: str, h: int, seq: int, mr: int,
    lr: int, lv: str, digest: str,
) -> Tuple[Optional[str], int]:
    """Change 36. The storage rule of changes 20 and 24, decided on the anchor: neither height
    nor seq goes below the anchored state; an equal (height, seq) is a replay iff the state digest
    is equal, and a replay rewrites a lost row. Returns (error or None, counter of the held state)."""
    t = (h, seq, mr, lr, lv, digest)
    sd = witness_state_digest(kid, *t)
    with db_lock:
        rec = anchor.record(kid)
        if rec is None and anchor.needs_seed(kid):
            return "anchor_unseeded", 0
        if rec is not None:
            if h < rec["h"] or seq < rec["seq"]:
                return "monotonic_regression", rec["c"]
            if (h, seq) == (rec["h"], rec["seq"]):
                if sd != rec["sd"]:
                    return "conflicting_equal_sequence_advance", rec["c"]
                cur = conn.cursor()
                if _anchored_row_ok(cur, kid, rec) is None:      # the plaintext comes back with the replay
                    try:
                        cur.execute("BEGIN IMMEDIATE")
                        _anchored_put_row(cur, kid, t, rec["c"])
                        cur.execute("COMMIT")
                    except Exception:
                        if conn.in_transaction:
                            cur.execute("ROLLBACK")
                return None, rec["c"]
        return _anchored_write_new(conn, anchor, kid, t, sd)


def sign_witness_receipt(
    seed: bytes, witness_id: str, kid: str, state: Tuple[Any, ...], generation: Optional[int] = None,
    counter: int = 0, nonce: Optional[str] = None, anchored_only: bool = False, state_digest: Optional[str] = None,
) -> Dict[str, Any]:
    """A witness's receipt for `state` (height, seq, max round, lock round, lock value, digest).
    generation None: protocol 2, exactly as before change 36. Otherwise protocol 3 (change 36):
    the signature also covers the generation, the anchor counter, the state digest, whether the
    plaintext fields are left out (anchored_only) and the nonce of a seeding query."""
    h, seq, mr, lr, lv, digest = state
    if generation is None:
        body = canonical_json({"v": WITNESS_PROTOCOL, "w": witness_id, "k": kid, "h": h, "seq": seq,
                               "mr": mr, "lr": lr, "lv": lv, "d": digest})
        return {
            "ok": True, "v": WITNESS_PROTOCOL, "witness_id": witness_id, "key_id": kid,
            "height": h, "max_seq": seq, "max_round": mr, "lock_round": lr, "lock_val": lv, "op_digest": digest,
            "sig_hex": ed25519_sign_any(seed, body).hex(),
        }
    sd = state_digest if state_digest is not None else witness_state_digest(kid, *state)
    if anchored_only:
        mr = lr = lv = digest = None
    body = canonical_json({"v": WITNESS_PROTOCOL_ANCHORED, "w": witness_id, "g": generation, "c": counter, "k": kid,
                           "h": h, "seq": seq, "mr": mr, "lr": lr, "lv": lv, "d": digest, "sd": sd,
                           "ao": anchored_only, "n": nonce})
    return {
        "ok": True, "v": WITNESS_PROTOCOL_ANCHORED, "witness_id": witness_id, "generation": generation,
        "anchor_counter": counter, "key_id": kid, "height": h, "max_seq": seq, "max_round": mr, "lock_round": lr,
        "lock_val": lv, "op_digest": digest, "state_digest": sd, "anchored_only": anchored_only, "nonce": nonce,
        "sig_hex": ed25519_sign_any(seed, body).hex(),
    }


def receipt_signed_body(resp: Dict[str, Any], generation: Optional[int]) -> Optional[bytes]:
    """The bytes a witness's receipt must be signed over, for a witness pinned at `generation`
    (None: an unanchored witness, protocol 2), or None if the receipt is not one that witness may
    give. Change 36: a protocol-3 receipt must name the pinned generation, and its state digest
    must be the digest of its plaintext (or, anchored-only, stand without plaintext)."""
    if generation is None:
        if resp.get("v") != WITNESS_PROTOCOL:
            return None
        return canonical_json({"v": resp["v"], "w": resp["witness_id"], "k": resp["key_id"], "h": resp["height"],
                               "seq": resp["max_seq"], "mr": resp["max_round"], "lr": resp["lock_round"],
                               "lv": resp["lock_val"], "d": resp["op_digest"]})
    if resp.get("v") != WITNESS_PROTOCOL_ANCHORED or not _is_int(resp.get("generation")) or resp["generation"] != generation:
        return None
    ao, sd, n, c = resp.get("anchored_only"), resp.get("state_digest"), resp.get("nonce"), resp.get("anchor_counter")
    if not (isinstance(ao, bool) and _is_hex64(sd) and (n is None or _is_hex64(n)) and _is_int(c) and c >= 0):
        return None
    if not (_is_int(resp.get("height")) and _is_int(resp.get("max_seq"))):
        return None
    plain = (resp.get("max_round"), resp.get("lock_round"), resp.get("lock_val"), resp.get("op_digest"))
    if ao:
        if any(x is not None for x in plain):
            return None
    elif witness_state_digest(resp.get("key_id"), resp["height"], resp["max_seq"], *plain) != sd:
        return None
    return canonical_json({"v": WITNESS_PROTOCOL_ANCHORED, "w": resp["witness_id"], "g": generation, "c": c,
                           "k": resp["key_id"], "h": resp["height"], "seq": resp["max_seq"], "mr": plain[0],
                           "lr": plain[1], "lv": plain[2], "d": plain[3], "sd": sd, "ao": ao, "n": n})


def verify_seed_answers(
    witness_id: str, peers: Dict[str, Dict[str, Any]], kid: str, nonce: str, state: Tuple[Any, ...], answers: Any,
) -> Optional[str]:
    """Change 36. Whether `answers` let a re-enrolled witness anchor `state` for `kid`: one signed
    answer from every other witness of the set (peers: witness id -> pinned key and generation),
    each to this seeding's nonce, each for this key and this exact state (height, seq and state
    digest). None if so, else the reason. Why every other witness and not two: an operation backed
    before the seeding began is held, at it or later, by at least one honest witness among the
    others, so all of them agreeing puts the seed at or past it; two can be a liar and an honest
    witness that is behind (WitnessAnchor.tla, the SEED_ALL = FALSE control)."""
    if not isinstance(answers, list) or len(answers) > 16:
        return "seed_bad_request"
    others = {w for w in peers if w != witness_id}
    sd = witness_state_digest(kid, *state)
    seen: Set[str] = set()
    for a in answers:
        if not isinstance(a, dict):
            return "seed_bad_request"
        w = a.get("witness_id")
        if w not in others or w in seen:
            continue
        if a.get("nonce") != nonce:
            return "seed_nonce_mismatch"
        try:
            body = receipt_signed_body(a, peers[w]["g"])
            ok = body is not None and ed25519_verify_any(bytes.fromhex(peers[w]["pub"]), body, bytes.fromhex(a["sig_hex"]))
        except Exception:
            ok = False
        if not ok:
            return "seed_bad_signature"
        if a.get("key_id") != kid or (a.get("height"), a.get("max_seq"), a.get("state_digest")) != (state[0], state[1], sd):
            return "seed_answers_disagree"
        seen.add(w)
    return None if seen == others else "seed_needs_every_other_witness"


def answer_matches(r: Optional[Dict[str, Any]], x: Tuple[Any, ...]) -> bool:
    """Whether a witness's answer holds exactly target x = (key, height, seq, max round, lock round,
    lock value, digest). Change 36: an anchored-only answer holds x iff its height, seq and state
    digest are x's; any other answer iff it states x field for field (as before)."""
    if r is None or r.get("key_id") != x[0]:
        return False
    if r.get("anchored_only") is True and r.get("v") == WITNESS_PROTOCOL_ANCHORED:   # signed only in protocol 3
        return (r.get("height"), r.get("max_seq")) == (x[1], x[2]) and r.get("state_digest") == witness_state_digest(*x)
    return receipt_states(r) == tuple(x)


def run_witness_daemon(cfg_path: str) -> None:
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    witness_id: str = cfg["witness_id"]
    seed = bytes.fromhex(cfg["seed_hex"])
    pin_to_key: Dict[str, str] = cfg["pin_to_key"]
    db_lock = threading.Lock()
    # Change 36: a witness with an anchor_path is anchored. Its anchor must exist and be its own,
    # of the configured generation (AnchorError otherwise: the witness does not start), and its
    # database is made to agree with it before any request is served.
    anchor: Optional[WitnessAnchor] = None
    generation: Optional[int] = None
    if cfg.get("anchor_path") is not None:
        generation = int(cfg["anchor_generation"])
        anchor = WitnessAnchor.open(cfg["anchor_path"], witness_id, generation)
    conn = open_witness_db(cfg["db_path"], anchored=anchor is not None)
    if anchor is not None:
        reconcile_witness_db(conn, anchor)
    quiet = QuietPeriod(anchor)                      # change 37: from this process's start, before anything is served
    nonces: Dict[str, Tuple[str, float]] = {}       # change 36: key -> (seeding nonce, expiry), one each
    nonce_lock = threading.Lock()

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cfg["srv_crt"], keyfile=cfg["srv_key"])
    srv_ctx.load_verify_locations(cafile=cfg["ca_crt"])
    srv_ctx.verify_mode = ssl.CERT_REQUIRED

    def sign_receipt(kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str) -> Dict[str, Any]:
        return sign_witness_receipt(seed, witness_id, kid, (h, seq, mr, lr, lv, digest))

    def anchored_answer(kid: str, nonce: Optional[str]) -> Dict[str, Any]:
        """Change 36: a QUERY answered from the anchor."""
        assert anchor is not None and generation is not None
        st = anchored_state(conn, db_lock, anchor, kid)
        if st["kind"] == "unseeded":
            return {"ok": False, "error": "anchor_unseeded"}
        if st["kind"] == "nothing":
            return sign_witness_receipt(seed, witness_id, kid, NOTHING_STATE, generation, 0, nonce)
        if st["kind"] == "full":
            return sign_witness_receipt(seed, witness_id, kid, st["tuple"], generation, st["c"], nonce)
        return sign_witness_receipt(seed, witness_id, kid, (st["h"], st["seq"], None, None, None, None), generation,
                                    st["c"], nonce, anchored_only=True, state_digest=st["sd"])

    def seed_key(req: Dict[str, Any], kid: str) -> Dict[str, Any]:
        """Change 36: anchor the state that every other witness, asked with this witness's nonce,
        holds exactly (verify_seed_answers). The nonce is used up by any attempt."""
        assert anchor is not None and generation is not None
        nonce = req.get("nonce")
        with nonce_lock:
            issued = nonces.pop(kid, None)
        if issued is None or not _is_hex64(nonce) or not hmac.compare_digest(issued[0], nonce) or time.monotonic() > issued[1]:
            return {"ok": False, "error": "seed_unknown_nonce"}
        st = req.get("state")
        if not (isinstance(st, list) and len(st) == 6 and witness_request_storable(*st)):
            return {"ok": False, "error": "bad_request"}
        state = tuple(st)
        try:
            peers = json.loads(Path(cfg["peers_path"]).read_text(encoding="utf-8"))
        except (KeyError, OSError, ValueError):
            return {"ok": False, "error": "seed_no_peers"}
        err = verify_seed_answers(witness_id, peers, kid, nonce, state, req.get("answers"))
        if err is not None:
            return {"ok": False, "error": err}
        with db_lock:
            if not anchor.needs_seed(kid):
                return {"ok": False, "error": "not_unseeded"}
            err, c = _anchored_write_new(conn, anchor, kid, state, witness_state_digest(kid, *state))
        if err is not None:
            return {"ok": False, "error": err}
        return sign_witness_receipt(seed, witness_id, kid, state, generation, c)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(2.0)
            try:
                ssock = srv_ctx.wrap_socket(self.request, server_side=True)
            except (ssl.SSLError, OSError):
                return
            try:
                peer_der = ssock.getpeercert(binary_form=True)
                if not peer_der:
                    return
                peer_pin = hashlib.sha256(peer_der).hexdigest()
                bound_kid = pin_to_key.get(peer_pin)
                if bound_kid is None:
                    ssock.sendall(b'{"ok":false,"error":"unauthorized_client_pin"}\n')
                    return
                buf = b""
                while not buf.endswith(b"\n") and len(buf) < 65536:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if not buf:
                    return
                req = json.loads(buf.decode("utf-8"))
                op = req.get("op")
                if op == "PING":
                    resp = {"ok": True, "witness_id": witness_id, "tls": ssock.version()}
                else:
                    kid = str(req.get("key_id", ""))
                    if kid != bound_kid:
                        resp = {"ok": False, "error": "cross_validator_spoof_refused"}
                    elif op == "ADVANCE" and req.get("v") != WITNESS_PROTOCOL:
                        resp = {"ok": False, "error": "unsupported_protocol"}      # change 24
                    elif op == "ADVANCE" and not witness_request_storable(
                            req.get("height"), req.get("seq"), req.get("max_round"), req.get("lock_round"),
                            req.get("lock_val"), req.get("op_digest")):
                        resp = {"ok": False, "error": "bad_request"}      # change 14
                    elif op == "ADVANCE" and anchor is not None:          # change 36
                        t = (req["height"], req["seq"], req["max_round"], req["lock_round"], req["lock_val"], req["op_digest"])
                        error, ctr = anchored_store_advance(conn, db_lock, anchor, kid, *t)
                        resp = (sign_witness_receipt(seed, witness_id, kid, t, generation, ctr) if error is None
                                else {"ok": False, "error": error})
                    elif op == "ADVANCE":
                        h, seq = req["height"], req["seq"]
                        mr, lr, lv, digest = req["max_round"], req["lock_round"], req["lock_val"], req["op_digest"]
                        error = witness_store_advance(conn, db_lock, kid, h, seq, mr, lr, lv, digest)
                        resp = sign_receipt(kid, h, seq, mr, lr, lv, digest) if error is None else {"ok": False, "error": error}
                    elif op == "QUERY" and anchor is not None:            # change 36
                        nonce = req.get("nonce")
                        resp = ({"ok": False, "error": "bad_request"} if nonce is not None and not _is_hex64(nonce)
                                else anchored_answer(kid, nonce))
                    elif op in ("SEED_CHALLENGE", "SEED") and anchor is not None and quiet.active():
                        resp = {"ok": False, "error": "anchor_quiet"}       # changes 36, 37: ANCHOR_REENROLL_QUIET_S
                    elif op == "SEED_CHALLENGE" and anchor is not None:   # change 36
                        if anchor.needs_seed(kid):
                            fresh = os.urandom(32).hex()
                            with nonce_lock:
                                nonces[kid] = (fresh, time.monotonic() + ANCHOR_SEED_NONCE_TTL_S)
                            resp = {"ok": True, "witness_id": witness_id, "nonce": fresh}
                        else:
                            resp = {"ok": False, "error": "not_unseeded"}
                    elif op == "SEED" and anchor is not None:             # change 36
                        resp = seed_key(req, kid)
                    elif op == "QUERY":
                        with db_lock:
                            row = conn.execute(
                                "SELECT height, max_seq, max_round, lock_round, lock_val, op_digest FROM watermarks WHERE key_id=?",
                                (kid,),
                            ).fetchone()
                        if row is None:
                            resp = sign_receipt(kid, 0, 0, -1, -1, "Nil", "")      # nothing recorded for this key
                        else:
                            resp = sign_receipt(kid, row[0], row[1], row[2], row[3], row[4], row[5])
                    else:
                        resp = {"ok": False, "error": "unknown_op"}
                ssock.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except (ssl.SSLError, OSError, json.JSONDecodeError, KeyError, ValueError, TypeError, AttributeError):
                return
            finally:
                try:
                    ssock.close()
                except OSError:
                    pass

    class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Srv(("127.0.0.1", int(cfg["port"])), Handler)
    signal.signal(signal.SIGTERM, lambda *_: (conn.close(), os._exit(0)))
    srv.serve_forever()


@dataclass(frozen=True)
class WitnessEndpoint:
    witness_id: str
    host: str
    port: int
    ed25519_pub_hex: str
    tls_cert_sha256: str
    anchor_generation: Optional[int] = None      # change 36: an anchored witness, pinned at this generation


def advance_request_key(payload: Dict[str, Any]) -> Tuple[Any, ...]:
    """Change 34. What identifies one ADVANCE request: key, height, sequence number, digest."""
    return (payload.get("key_id"), payload.get("height"), payload.get("seq"), payload.get("op_digest"))


def parse_witness_refusal(raw: bytes) -> Optional[str]:
    """Change 34. The error code of a witness's refusal ({"ok": false, "error": "<code>"}), or None
    for anything else. Only codes of lower-case letters and underscores, at most 64 long."""
    try:
        resp = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(resp, dict) or resp.get("ok") is not False:
        return None
    err = resp.get("error")
    if not isinstance(err, str) or not 0 < len(err) <= 64 or any(c not in "abcdefghijklmnopqrstuvwxyz_" for c in err):
        return None
    return err


def parse_witness_reply(raw: bytes, ep: WitnessEndpoint, verify_sig: bool) -> Optional[Dict[str, Any]]:
    """Change 23. The receipt in a witness's reply, or None. Whatever the bytes are and whatever
    reading them raises (a list, null, a number where the signature belongs, nesting too deep
    to parse), that witness counts as silent: one faulty witness is within the 3-of-4
    threshold and must not end a validator."""
    try:
        resp = json.loads(raw.decode("utf-8"))
        if not isinstance(resp, dict) or resp.get("ok") is not True:
            return None
        if verify_sig and resp.get("witness_id") != ep.witness_id:
            return None                              # a receipt must name the witness that signed it
        if verify_sig:
            # Change 24: and speak this protocol. Change 36: an anchored witness speaks protocol 3,
            # at its pinned generation, with a state digest that is that of its plaintext.
            body = receipt_signed_body(resp, ep.anchor_generation)
            if body is None:
                return None
            if not ed25519_verify_any(bytes.fromhex(ep.ed25519_pub_hex), body, bytes.fromhex(resp["sig_hex"])):
                return None
        return resp
    except Exception:
        return None


WITNESS_EXCHANGE_DEADLINE_S = 1.5     # for one whole exchange with a witness: connect, handshake, request and reply

# Change 37 (owner's decision of 2026-11-27): a whole witness round has one deadline, set before
# its first exchange is dispatched. A reply counts only if it was read before that deadline, and
# no exchange is dispatched after it, so every receipt a round counts was given within
# WITNESS_ROUND_LIMIT_S of the round's start, however the signer is paused. Before, each exchange
# had its own deadline from its own launch and the round's deadline was taken after the loop that
# launched them, so a pause inside that loop spread one round's receipts without bound
# (WitnessRecoveryTime.tla, rt_adv_spread4; verification/test_p5_round_deadline.py).
# The round lasts one exchange deadline plus WITNESS_ROUND_SLACK_S, as the old round's deadline
# did (2.5 s), but measured from before its first exchange is dispatched.
WITNESS_ROUND_SLACK_S = 1.0


def witness_round_limit_s() -> float:
    """Change 37. The length of a whole witness round (read at each round)."""
    return WITNESS_EXCHANGE_DEADLINE_S + WITNESS_ROUND_SLACK_S


WITNESS_ROUND_LIMIT_S = witness_round_limit_s()
# Change 37: the start-up check (verify_continuity) counts answers from several rounds (its
# first query, a re-query after seeding, a change-35 repair), so the whole check is one decision
# with its own window: every round and exchange it makes ends by this long after it began.
# Without it, a pause between two of those rounds let one start count an answer given before a
# witness's re-enrolment and a receipt given after its seeding (test_p5_round_deadline.py,
# StartupWindowTest). Longer than one round, so a first round that waits out a slow witness still
# leaves time for a repair, and checked against the quiet period like the round.
WITNESS_DECISION_LIMIT_S = 4.0
# The largest rate error assumed for the elapsed-time clocks below over one interval: NTP slews
# CLOCK_MONOTONIC and CLOCK_BOOTTIME by at most 500 ppm, and never steps them; this is twice that.
CLOCK_RATE_ERROR = 0.001

def probe_round_clock(tm: Any = time) -> Tuple[str, Callable[[], float], bool]:
    """Change 37. The clock witness rounds are timed on, as (name, clock, suspend_aware).
    CLOCK_BOOTTIME (Linux) if the OS has it and reading it works: it never steps, NTP may slew it
    within CLOCK_RATE_ERROR, and it keeps counting while the host is suspended, so a suspended
    signer cannot hold a round open past its deadline unseen. Otherwise time.monotonic(): it never
    steps, but on some systems (macOS, for one) it stops while the host is suspended, so a round
    could outlast its deadline in real time; such a clock is not suspend-aware. A missing
    attribute and a clock_gettime that fails (an old kernel) both give the fallback."""
    clock_id = getattr(tm, "CLOCK_BOOTTIME", None)
    gettime = getattr(tm, "clock_gettime", None)
    if clock_id is not None and gettime is not None:
        try:
            gettime(clock_id)
        except (OSError, ValueError):
            pass
        else:
            return "CLOCK_BOOTTIME", lambda: gettime(clock_id), True
    return "monotonic", tm.monotonic, False


ROUND_CLOCK_NAME, _ROUND_CLOCK, ROUND_CLOCK_SUSPEND_AWARE = probe_round_clock()


def round_clock() -> float:
    """Change 37. Elapsed time for witness rounds and start-up checks (probe_round_clock). A client
    with any anchored witness refuses to run unless it is suspend-aware (PinnedMTLSWitnessClient)."""
    return _ROUND_CLOCK()


def check_timing_bounds(round_limit_s: float, quiet_s: float, rate_error: float) -> None:
    """Change 37. The longest a round can last, read on a clock that may run slow by rate_error,
    must be strictly shorter than the shortest quiet period, read on a clock that may run fast by
    rate_error: round_limit_s * (1 + rate_error) < quiet_s * (1 - rate_error). Otherwise one round
    could hold a receipt from a re-enrolled witness's old generation and one given after it is
    seeded (WitnessRecoveryTime.tla). ValueError if not."""
    if not (0 <= rate_error < 1 and round_limit_s > 0 and round_limit_s * (1 + rate_error) < quiet_s * (1 - rate_error)):
        raise ValueError(f"timing bound violated: round {round_limit_s} s, quiet period {quiet_s} s, "
                         f"clock rate error {rate_error}")


check_timing_bounds(WITNESS_ROUND_LIMIT_S, ANCHOR_REENROLL_QUIET_S, CLOCK_RATE_ERROR)     # and again at every round
check_timing_bounds(WITNESS_DECISION_LIMIT_S, ANCHOR_REENROLL_QUIET_S, CLOCK_RATE_ERROR)  # and at every start-up check


def read_reply_line(sock: Any, deadline_s: float, clock: Callable[[], float] = time.monotonic) -> bytes:
    """Change 23. One reply line from a witness, read within deadline_s in all (what is left of
    the exchange's deadline); b"" if it has not all arrived by then. Earlier behaviour (also in the
    supplied file): each read had 1.5 s but the reply as a whole had no limit, so a witness sending
    a byte a second held a request, and with it the validator, for as long as 65,536 bytes take."""
    end = clock() + deadline_s
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < 65536:
        left = end - clock()
        if left <= 0:
            return b""
        sock.settimeout(min(1.5, left))
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def receipt_states(resp: Dict[str, Any]) -> Tuple[Any, ...]:
    """What a witness's receipt states: (key, height, sequence number, max round, lock round,
    lock value, operation digest)."""
    return (resp.get("key_id"), resp.get("height"), resp.get("max_seq"),
            resp.get("max_round"), resp.get("lock_round"), resp.get("lock_val"), resp.get("op_digest"))


class PinnedMTLSWitnessClient:
    def __init__(
        self, endpoints: Tuple[WitnessEndpoint, ...], ca_crt: Path,
        client_crt: Path, client_key: Path, threshold: int = 3, production_mode: bool = False,
    ) -> None:
        if production_mode:
            seen: Set[str] = set()
            for ep in endpoints:
                if ep.host.lower() == "localhost" or ipaddress.ip_address(ep.host).is_loopback:
                    raise SignerRejection("PRODUCTION_NO_GO: Loopback witness host refused")
                if ep.host in seen or len(ep.tls_cert_sha256) != 64:
                    raise SignerRejection("PRODUCTION_NO_GO: Duplicate host or missing TLS pin")
                seen.add(ep.host)
        # Change 24: three of four receipts mean something only if the four are four. Witnesses
        # that share an identity, a signing key or a TLS pin are one witness counted twice.
        # Keys and pins are compared as the bytes they spell: receipts are verified with
        # bytes.fromhex(key), which reads "AB" and "ab" as one key.
        try:
            keys = [bytes.fromhex(ep.ed25519_pub_hex) for ep in endpoints]
            pins = [bytes.fromhex(ep.tls_cert_sha256) for ep in endpoints]
        except (TypeError, ValueError):
            raise SignerRejection("Witness set refused: a signing key or a TLS pin is not hexadecimal") from None
        for what, values in (("identities", [ep.witness_id for ep in endpoints]), ("signing keys", keys), ("TLS pins", pins)):
            if len(set(values)) != len(values):
                raise SignerRejection(f"Witness set refused: {what} are not pairwise distinct")
        # Change 37 (owner's review of 9a4fed9): an anchored witness's quiet period separates its
        # old generation from its new one only if no round outlasts it in real time. A round clock
        # that stops while this host is suspended cannot promise that, so any anchored endpoint,
        # one in a mixed set included, needs a working CLOCK_BOOTTIME; an unanchored set keeps the
        # time.monotonic() fallback.
        if any(ep.anchor_generation is not None for ep in endpoints) and not ROUND_CLOCK_SUSPEND_AWARE:
            raise SignerRejection(f"Witness set refused: an anchored witness needs a working CLOCK_BOOTTIME "
                                  f"round clock, and this host has {ROUND_CLOCK_NAME}")
        self.endpoints = endpoints
        self.threshold = threshold
        self._busy: Dict[str, bool] = {}             # change 26: witnesses still inside an earlier exchange
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_verify_locations(cafile=str(ca_crt))
        self._ctx.load_cert_chain(certfile=str(client_crt), keyfile=str(client_key))
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_REQUIRED

    def _exchange(self, ep: WitnessEndpoint, payload: Dict[str, Any]) -> Optional[bytes]:
        """One request to one witness over pinned mTLS; the raw reply, or None if it cannot be had.
        Change 23: connecting, the handshake, the request and the reply share one deadline, so
        no witness holds a request longer than WITNESS_EXCHANGE_DEADLINE_S.
        Change 37: inside a round (_rpc_all, which sets this thread's round deadline) the
        exchange also ends at the round's deadline: one that has not begun by then sends nothing,
        and a reply read after it is no reply."""
        end = time.monotonic() + WITNESS_EXCHANGE_DEADLINE_S
        round_end: Optional[float] = getattr(self.__dict__.setdefault("_round_tls", threading.local()), "deadline", None)

        def left() -> float:
            remaining = end - time.monotonic()
            if round_end is not None:
                remaining = min(remaining, round_end - round_clock())
            if remaining <= 0:
                raise TimeoutError("witness exchange deadline")       # an OSError: caught below
            return remaining

        try:
            with socket.create_connection((ep.host, ep.port), timeout=left()) as raw:
                raw.settimeout(left())                                # the handshake's own limit
                with self._ctx.wrap_socket(raw, server_hostname=ep.host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if not der or not hmac.compare_digest(hashlib.sha256(der).digest(), bytes.fromhex(ep.tls_cert_sha256)):
                        return None
                    ssock.settimeout(left())
                    ssock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                    buf = read_reply_line(ssock, left())
            if round_end is not None and round_clock() > round_end:
                return None                                           # change 37: read too late for its round
            return buf or None
        except (ssl.SSLError, OSError, ValueError):
            return None

    def rpc_one(self, ep: WitnessEndpoint, payload: Dict[str, Any], verify_sig: bool = True) -> Optional[Dict[str, Any]]:
        raw = self._exchange(ep, payload)
        reply = None if raw is None else parse_witness_reply(raw, ep, verify_sig)
        if payload.get("op") in ("QUERY", "SEED_CHALLENGE", "SEED"):
            # Change 36: what this witness last refused about this key, per operation (cleared by
            # any other outcome), e.g. anchor_unseeded from a re-enrolled witness.
            seen = self.__dict__.setdefault("_op_refusals", {})
            err = None if raw is None or reply is not None else parse_witness_refusal(raw)
            with self.__dict__.setdefault("_refusal_lock", threading.Lock()):
                seen[(ep.witness_id, payload.get("key_id"), payload["op"])] = err
        if raw is not None and payload.get("op") == "ADVANCE":
            # Change 34 (O6): remember what this witness last said about this exact request. The
            # answer came over the connection pinned to this witness's certificate.
            refusals, lock = self.__dict__.setdefault("_refusals", {}), self.__dict__.setdefault("_refusal_lock", threading.Lock())
            key = advance_request_key(payload)
            with lock:
                if reply is not None:
                    refusals.pop(ep.witness_id, None)
                else:
                    err = parse_witness_refusal(raw)
                    if err is not None:
                        refusals[ep.witness_id] = (key, err)
        return reply

    def refused_by(self, payload: Dict[str, Any], error: str) -> List[str]:
        """Change 34. The witnesses whose last answer to this exact ADVANCE request was `error`."""
        key = advance_request_key(payload)
        refusals, lock = self.__dict__.setdefault("_refusals", {}), self.__dict__.setdefault("_refusal_lock", threading.Lock())
        with lock:
            return sorted(w for w, (k, e) in refusals.items() if k == key and e == error)

    def _rpc_all(
        self, payload: Dict[str, Any], enough: Optional[Callable[[List[Optional[Dict[str, Any]]]], bool]] = None,
        only: Optional[Set[int]] = None,
    ) -> List[Optional[Dict[str, Any]]]:
        """Contact every witness at once (or only the endpoints whose indexes are in `only`),
        one short-lived daemon thread each (TLS and socket I/O release the GIL). One result
        per endpoint; None for a witness with no usable answer.
        Change 26: returns as soon as enough(results) holds, without waiting for the rest;
        otherwise when every witness has answered or run out of time. A witness still busy
        with an earlier exchange is not asked again and counts as silent this time, so a slow
        witness holds one thread, not one per request.
        A request that arrives late can only be one that was backed, or one that is still
        pending and will be repeated unchanged (changes 17 and 25): the signer sends nothing
        else. A witness stores it if it is ahead of what it holds and refuses it otherwise.
        Change 37: the round has one deadline, witness_round_limit_s() on round_clock() from
        before its first exchange is dispatched. No exchange is dispatched after it, each
        exchange ends at it at the latest (_exchange), and a reply read after it is no reply. So
        every result this returns was read, and every receipt in it given, within one round
        window, however long the signer is paused in between; a round that runs out leaves its
        caller without the receipts, and a journalled request stays pending unchanged. Before, a
        pause inside the dispatch loop gave the later exchanges fresh deadlines and the round's
        own deadline was taken after the loop."""
        busy = self._busy
        done: "queue.Queue[Tuple[int, Optional[Dict[str, Any]]]]" = queue.Queue()
        tls = self.__dict__.setdefault("_round_tls", threading.local())
        limit = witness_round_limit_s()
        check_timing_bounds(limit, ANCHOR_REENROLL_QUIET_S, CLOCK_RATE_ERROR)    # a misconfigured round is refused
        deadline = round_clock() + limit
        decision = getattr(tls, "decision", None)    # change 37: inside a start-up check, its window too
        if decision is not None:
            deadline = min(deadline, decision)

        def ask(i: int, ep: WitnessEndpoint) -> None:
            reply: Optional[Dict[str, Any]] = None
            tls.deadline = deadline
            try:
                reply = self.rpc_one(ep, payload)
                if round_clock() > deadline:
                    reply = None                     # change 37: too late for this round
            except Exception:
                reply = None
            finally:
                tls.deadline = None
                busy[ep.witness_id] = False
                done.put((i, reply))

        results: List[Optional[Dict[str, Any]]] = [None] * len(self.endpoints)
        waiting = 0
        for i, ep in enumerate(self.endpoints):
            if busy.get(ep.witness_id) or (only is not None and i not in only):
                continue
            if round_clock() >= deadline:
                break                                # change 37: nothing is dispatched after the deadline
            busy[ep.witness_id] = True
            try:
                threading.Thread(target=ask, args=(i, ep), daemon=True).start()
            except RuntimeError:                     # no thread to be had: silent this time, and asked again next time
                busy[ep.witness_id] = False
                continue
            waiting += 1
        while waiting and not (enough is not None and enough(results)):
            try:
                i, reply = done.get(timeout=max(0.0, deadline - round_clock()))
            except queue.Empty:
                break
            results[i] = reply
            waiting -= 1
        return results

    # ---- change 36: seeding a re-enrolled witness ---------------------------------------------
    def last_refusal(self, ep: WitnessEndpoint, kid: str, op: str = "QUERY") -> Optional[str]:
        """Change 36. What `ep` refused the last time it was sent `op` about `kid`, or None."""
        with self.__dict__.setdefault("_refusal_lock", threading.Lock()):
            return self.__dict__.setdefault("_op_refusals", {}).get((ep.witness_id, kid, op))

    def seed_challenge(self, ep: WitnessEndpoint, kid: str) -> Optional[str]:
        """Change 36. A fresh nonce from a witness that must be seeded for `kid`, or None."""
        r = self.rpc_one(ep, {"op": "SEED_CHALLENGE", "key_id": kid}, verify_sig=False)
        if r is None or r.get("witness_id") != ep.witness_id or not _is_hex64(r.get("nonce")):
            return None
        return str(r["nonce"])

    def query_nonce(self, ep: WitnessEndpoint, kid: str, nonce: str) -> Optional[Dict[str, Any]]:
        """Change 36. A witness's signed answer about `kid`, bound to a seeding nonce, or None."""
        r = self.rpc_one(ep, {"op": "QUERY", "key_id": kid, "nonce": nonce})
        return r if r is not None and r.get("key_id") == kid and r.get("nonce") == nonce else None

    def send_seed(self, ep: WitnessEndpoint, kid: str, nonce: str, state: Tuple[Any, ...],
                  answers: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Change 36. Ask `ep` to anchor `state` for `kid` on the strength of `answers`; its receipt
        for exactly that state, or None (last_refusal(ep, kid, "SEED") says why)."""
        r = self.rpc_one(ep, {"op": "SEED", "key_id": kid, "nonce": nonce, "state": list(state), "answers": answers})
        return r if answer_matches(r, (kid,) + tuple(state)) and r.get("anchored_only") is False else None

    def seed_unseeded(self, kid: str, candidates: Tuple[Tuple[Any, ...], ...] = (),
                      only: Optional[Set[int]] = None) -> List[str]:
        """Change 36. Seed every re-enrolled witness that must be seeded for `kid` (or those whose
        indexes are in `only`): for each, a nonce from it, then the nonce-bound answers of every
        other witness, which must all hold one exact state; the witness checks them itself
        (verify_seed_answers), so nothing here is trusted. The plaintext comes from an answer that
        has it, or from `candidates` (states this signer knows) by state digest. Returns the
        witnesses seeded. Only a fully anchored witness set can seed."""
        if any(ep.anchor_generation is None for ep in self.endpoints):
            return []
        seeded: List[str] = []
        n = len(self.endpoints)
        for i in sorted(range(n) if only is None else only):
            ep = self.endpoints[i]
            nonce = self.seed_challenge(ep, kid)
            if nonce is None:
                continue
            others = [j for j in range(n) if j != i]
            got = self._rpc_all({"op": "QUERY", "key_id": kid, "nonce": nonce}, only=set(others))
            answers = [got[j] for j in others]
            ok = [a for a in answers if a is not None and a.get("key_id") == kid and a.get("nonce") == nonce]
            if len(ok) != len(others) or len({(a["height"], a["max_seq"], a["state_digest"]) for a in ok}) != 1:
                continue                              # every other witness, on one exact state, or nothing
            full = next((a for a in ok if a.get("anchored_only") is False), None)
            if full is not None:
                state: Optional[Tuple[Any, ...]] = receipt_states(full)[1:]
            else:
                state = next((tuple(c) for c in candidates if witness_state_digest(kid, *c) == ok[0]["state_digest"]), None)
            if state is None:
                continue
            if self.send_seed(ep, kid, nonce, state, ok) is not None:
                seeded.append(ep.witness_id)
        return seeded

    def attest_advance(self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str) -> None:
        # Change 23: a receipt backs this request only if it states this request.
        # Change 24: the request, and so the receipt, names the operation by digest.
        want = (kid, h, seq, mr, lr, lv, digest)

        def backed(results: List[Optional[Dict[str, Any]]]) -> bool:
            return sum(1 for r in results if r is not None and receipt_states(r) == want) >= self.threshold

        payload = {"op": "ADVANCE", "v": WITNESS_PROTOCOL, "key_id": kid, "height": h, "seq": seq,
                   "max_round": mr, "lock_round": lr, "lock_val": lv, "op_digest": digest}
        results = self._rpc_all(payload, enough=backed)
        if not backed(results):
            ok = sum(1 for r in results if r is not None and receipt_states(r) == want)
            # Change 34 (O6): two distinct witnesses hold another operation under this sequence
            # number. One witness saying so is not enough: one faulty witness must not stop a
            # validator. Two cannot both be wrong within the fault model, and only another live
            # copy of this key asks for another operation at the same number.
            conflicting = self.refused_by(payload, "conflicting_equal_sequence_advance")
            if len(conflicting) >= 2:
                raise DuplicateSignerDetected(
                    f"another live copy of {kid} holds seq {seq} at height {h} on witnesses {', '.join(conflicting)}; "
                    f"this copy halts and signs nothing more (remove one copy)")
            raise WitnessShortfall(f"mTLS witness quorum failed: {ok} < {self.threshold}")

    def register_key(self, kid: str, digest: str) -> None:
        """Change 30. Bootstrap registration: every witness of the set, not three, stores the
        registration watermark (0, 0, -1, -1, Nil, digest) and returns a receipt for it. It is an
        ADVANCE request at seq 0, so a witness that holds anything for the key refuses it
        (monotonic_regression, or conflicting_equal_sequence_advance for another digest at
        seq 0) and one that already holds this registration answers it as a replay.
        Nothing is written unless every witness first answers that it holds nothing for the key
        or exactly this registration. Any other answer means the key has a history: that is
        final (RegistrationRefused), and no witness is written to. A witness that does not
        answer makes it undecided (WitnessShortfall), again with nothing written. Found in the
        contract review of cf68550: as first written the ADVANCE went out at once, so a failed
        registration still left the seq-0 watermark on witnesses that had lost their databases;
        the start-up replay of change 27 then took them for witnesses that were behind and
        brought them up to a stale copy's state, and with two wiped witnesses that copy started."""
        want = (kid, 0, 0, -1, -1, "Nil", digest)
        nothing = (kid, 0, 0, -1, -1, "Nil", "")
        everyone = len(self.endpoints)
        # Change 36: an answer counts for what it holds; an anchored-only answer (a wiped
        # anchored witness) is matched by its state digest, so it is history unless it is exactly
        # this registration. An anchored witness never answers "nothing" for a key it anchored.
        held = [None if r is None or r.get("key_id") != kid
                else ("clean" if answer_matches(r, nothing) or answer_matches(r, want) else "history")
                for r in self._rpc_all({"op": "QUERY", "key_id": kid})]
        history = [s for s in held if s == "history"]
        if history:
            raise RegistrationRefused(f"{len(history)} of {everyone} witnesses hold a history for this key")
        if any(s is None for s in held):
            raise WitnessShortfall(f"bootstrap registration needs every witness to answer: "
                                   f"{sum(s is not None for s in held)} of {everyone}")

        def backed(results: List[Optional[Dict[str, Any]]]) -> bool:
            return sum(1 for r in results if r is not None and receipt_states(r) == want) >= everyone

        results = self._rpc_all({"op": "ADVANCE", "v": WITNESS_PROTOCOL, "key_id": kid, "height": 0, "seq": 0,
                                 "max_round": -1, "lock_round": -1, "lock_val": "Nil", "op_digest": digest},
                                enough=backed)
        if not backed(results):
            ok = sum(1 for r in results if r is not None and receipt_states(r) == want)
            raise WitnessShortfall(f"bootstrap registration needs every witness: {ok} of {everyone}")

    def verify_continuity(
        self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str,
        pending: Optional[Tuple[int, int, int, int, str, str]] = None,
    ) -> bool:
        """The start-up check (_continuity_check, below) as one decision (change 37): every round
        and every exchange it makes ends by WITNESS_DECISION_LIMIT_S on round_clock() after it
        began, so every answer and receipt it counts was given within one window shorter than a
        re-enrolled witness's quiet period, however long the signer pauses between its rounds.
        Answers that come too late are silence, so a check that runs out is undecided
        (WitnessShortfall), never a mismatch, and is made again from the start.
        The window is checked once more before either result is returned (owner's review of
        9a4fed9): a signer paused after its answers were in, and resuming after the window, has
        neither a start nor a final mismatch it can vouch for, so that is undecided too."""
        check_timing_bounds(WITNESS_DECISION_LIMIT_S, ANCHOR_REENROLL_QUIET_S, CLOCK_RATE_ERROR)
        tls = self.__dict__.setdefault("_round_tls", threading.local())
        saved = (getattr(tls, "decision", None), getattr(tls, "deadline", None))
        decision = round_clock() + WITNESS_DECISION_LIMIT_S
        tls.decision = tls.deadline = decision                     # direct exchanges too (seeding)
        try:
            same = self._continuity_check(kid, h, seq, mr, lr, lv, digest, pending)
        finally:
            tls.decision, tls.deadline = saved
        if round_clock() > decision:
            raise WitnessShortfall(f"start-up check outlasted its {WITNESS_DECISION_LIMIT_S} s window: undecided")
        return same

    def _continuity_check(
        self, kid: str, h: int, seq: int, mr: int, lr: int, lv: str, digest: str,
        pending: Optional[Tuple[int, int, int, int, str, str]] = None,
    ) -> bool:
        """Change 23. True if at least the threshold of witnesses hold exactly this state. False
        if that cannot be so whatever the silent witnesses hold: the answers that agree, plus
        every witness that did not answer (or that was sent the replay below and gave no
        receipt for it), are still fewer than the threshold. Otherwise nothing can be decided
        yet, and that is a WitnessShortfall, not a mismatch.
        An answer about another key is no answer.
        Change 25: `pending` is the request the signer journalled and has yet to see backed
        (height, seq, max round, lock round, lock value, digest). A witness that already
        recorded it holds the signer's state as much as one that did not.
        Change 27: a witness that answers with an older state of this key is sent the signer's
        last recorded operation again, and counts if it then answers with a receipt for it.
        That operation was backed before it was recorded, so it is part of the key's history;
        a witness stores it only if it is ahead of what the witness holds. It is sent to no
        other witness, and never to one that holds nothing for the key: that is what a
        witness that lost its database looks like, and such a witness cannot say that nothing
        newer was backed.
        Change 32 (owner's decision of 2026-11-25): the operation is sent only when at least
        threshold - 1 witnesses (two of four) already hold the signer's state or its journalled
        request. A stale copy then needs two witnesses at exactly its stale state before any
        witness is brought up to it; witnesses put back to an older state they once held (a
        restored backup, or a wiped one that a second copy's registration landed on) no longer
        make up the difference. Until two hold it, the lagging witnesses are counted as
        reachable only if the silent ones could still make two, so a start that can no longer
        reach the threshold is still final. Earlier behaviour: one witness holding the state was
        enough to bring two that were behind up to it, and with two wiped witnesses and a second
        copy's late registration a stale copy started (registration_race_probe.py on 26a2cc2).
        Change 35 (owner's decision O1-32B, EXACT_TARGET, Revision 3 ruling of 2026-11-25): one
        exact state at a time. Changes 25 to 32 counted a witness holding the recorded state and
        one holding the journalled request toward one total, and replayed the recorded state.
        Now each target (the journalled request first, then the recorded state) is counted on
        its own, by equality of the whole tuple (key, height, seq, max round, lock round, lock
        value, digest) and never added to the other's count:
          start   iff  some target is held exactly by the threshold of witnesses;
          repair  at most one target, the journalled request first: one with a digest that
                  threshold - 1 witnesses hold exactly, sent only to the witnesses that hold an
                  older state of the key (height and seq each no greater, not both equal; never
                  one that holds nothing, a conflicting state at the same seq, or a newer one).
                  Only a receipt for exactly that target counts, and it replaces that witness's
                  answer; a witness that gives none counts as silent. Start iff that target then
                  has the threshold of exact receipts;
          wait    (ExactTargetWait, RECOVERY_WAIT_EXACT_TARGET) iff some target could still reach
                  the threshold: its holders plus the silent witnesses reach it, or, for a target
                  with a digest, reach threshold - 1 and, with the witnesses behind it, the threshold;
          final   mismatch otherwise.
        `pending` is validated before this is called (_restore_pending). Starting is not signing:
        a journalled request still settles through settle_pending and three exact ADVANCE
        receipts before anything is released. The cost (with one faulty witness too): two
        witnesses at the recorded state, one at the journalled request and one silent now wait,
        where they used to start; and the journalled request may now be the one sent at start-up."""
        t = self.threshold
        recorded = (kid, h, seq, mr, lr, lv, digest)
        journalled = None if pending is None else (kid,) + tuple(pending)
        targets = ([journalled] if journalled is not None and journalled != recorded else []) + [recorded]
        nothing = (kid, 0, 0, -1, -1, "Nil", "")

        def held(r: Optional[Dict[str, Any]]) -> Optional[Tuple[Any, ...]]:
            return receipt_states(r) if r is not None and r.get("key_id") == kid else None

        def count(rs: List[Optional[Dict[str, Any]]], x: Tuple[Any, ...]) -> int:
            # Change 36: an anchored-only answer holds x iff its state digest is x's.
            return sum(1 for r in rs if held(r) is not None and answer_matches(r, x))

        def behind(r: Optional[Dict[str, Any]], x: Tuple[Any, ...]) -> bool:
            s = held(r)
            if s is None or s == nothing or not (_is_int(s[1]) and _is_int(s[2])):
                return False
            return s[1] <= x[1] and s[2] <= x[2] and (s[1], s[2]) != (x[1], x[2])

        # Change 36: with anchored witnesses the first query waits for every answer (at most one
        # exchange deadline), so that a re-enrolled witness's refusal is seen and it can be seeded
        # before anything is counted. Seeding is safe whoever drives it (verify_seed_answers).
        anchored = any(ep.anchor_generation is not None for ep in self.endpoints)
        results = self._rpc_all({"op": "QUERY", "key_id": kid},
                                enough=None if anchored else (lambda rs: any(count(rs, x) >= t for x in targets)))
        unseeded: Set[int] = set()
        if anchored:
            unseeded = {i for i, ep in enumerate(self.endpoints)
                        if results[i] is None and self.last_refusal(ep, kid) == "anchor_unseeded"}
            seeded = set(self.seed_unseeded(kid, tuple(x[1:] for x in targets), only=unseeded)) if unseeded else set()
            again = {i for i, ep in enumerate(self.endpoints) if ep.witness_id in seeded}
            unseeded -= again
            if again:
                replies = self._rpc_all({"op": "QUERY", "key_id": kid}, only=again)
                for i in again:
                    results[i] = replies[i]

        def start() -> bool:
            # Change 36: a seed needs every other witness on one exact state; one that was behind
            # may only now have been brought up by the repair, so the rest are tried once more.
            if unseeded:
                self.seed_unseeded(kid, tuple(x[1:] for x in targets), only=unseeded)
            return True

        if any(count(results, x) >= t for x in targets):
            return start()
        chosen = next((x for x in targets if x[-1] and count(results, x) >= t - 1
                       and any(behind(r, x) for r in results)), None)
        if chosen is not None:
            lagging = {i for i, r in enumerate(results) if behind(r, chosen)}
            have = count(results, chosen)
            _, ch, cs, cm, cl, cv, cd = chosen
            replies = self._rpc_all({"op": "ADVANCE", "v": WITNESS_PROTOCOL, "key_id": kid, "height": ch, "seq": cs,
                                     "max_round": cm, "lock_round": cl, "lock_val": cv, "op_digest": cd},
                                    enough=lambda rs: have + sum(1 for i in lagging if held(rs[i]) == chosen) >= t,
                                    only=lagging)
            for i in lagging:                            # replace, never add: one answer per witness
                results[i] = replies[i] if held(replies[i]) == chosen else None
            if count(results, chosen) >= t:
                return start()
        silent = sum(1 for r in results if held(r) is None)
        for x in targets:
            potential = count(results, x) + silent
            older = sum(1 for r in results if behind(r, x))
            if potential >= t or (x[-1] and potential >= t - 1 and potential + older >= t):
                raise ExactTargetWait({json.dumps(list(y[1:]), separators=(",", ":")): count(results, y) for y in targets},
                                      silent, None if journalled is None else list(journalled[1:]))
        return False


# =============================================================================
# 5. MULTI-HEIGHT MANDATORY DURABLE SIGNER (MAdvanceHeight + PinnedPolicy)
# =============================================================================

SIGNER_SCHEMA = """
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS signed_slots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL, epoch INTEGER NOT NULL, height INTEGER NOT NULL,
    round_num INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('PREVOTE', 'PRECOMMIT')),
    value TEXT NOT NULL, body_bytes BLOB NOT NULL, sig_hex TEXT NOT NULL,
    proposal_json TEXT, prior_qc_json TEXT, curr_qc_json TEXT,
    UNIQUE(domain, epoch, height, round_num, kind)
);
CREATE TABLE IF NOT EXISTS lock_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL, epoch INTEGER NOT NULL,
    lock_round INTEGER NOT NULL, lock_val TEXT NOT NULL, qc_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS height_commits (
    height INTEGER PRIMARY KEY,
    epoch INTEGER NOT NULL,
    round_num INTEGER NOT NULL,
    value TEXT NOT NULL,
    next_epoch INTEGER NOT NULL,
    commit_qc_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS precommit_intents (
    intent_id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL, round_num INTEGER NOT NULL, kind TEXT NOT NULL,
    value TEXT NOT NULL, resolved INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1))
);
CREATE TABLE IF NOT EXISTS pending_requests (
    intent_id    INTEGER PRIMARY KEY,
    op           TEXT NOT NULL CHECK (op IN ('VOTE', 'HEIGHT')),
    height       INTEGER NOT NULL,
    seq          INTEGER NOT NULL,
    max_round    INTEGER NOT NULL,
    lock_round   INTEGER NOT NULL,
    lock_val     TEXT NOT NULL,
    op_digest    TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS no_upd_slots BEFORE UPDATE ON signed_slots BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_del_slots BEFORE DELETE ON signed_slots BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_upd_hc BEFORE UPDATE ON height_commits BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_del_hc BEFORE DELETE ON height_commits BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TABLE IF NOT EXISTS key_registration (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    digest TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS no_upd_reg BEFORE UPDATE ON key_registration BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_del_reg BEFORE DELETE ON key_registration BEGIN SELECT RAISE(ABORT, 'append-only'); END;
"""


@dataclass(frozen=True)
class PendingAttempt:
    """Change 17. A witness request that was not backed, kept exactly as it was sent, with what
    to do once it is: `finish` records the signature (or the new height) and returns
    ("VOTE", vote, certificate behind a new lock or None) or ("HEIGHT", (height, epoch), None).
    Change 25: the same record is in the signer's database (pending_requests) before any
    witness is asked, so a restarted signer has it again."""
    intent_id: int
    height: int
    seq: int
    max_round: int
    lock_round: int
    lock_val: str
    op_digest: str
    finish: Callable[[], Tuple[str, Any, Optional["QuorumCert"]]]


class MultiHeightDurableSigner:
    """
    Implements WovenP2_MultiHeightEpoch.tla runtime contract:
      - Unbounded height advance h -> h + 1 strictly via verified PRECOMMIT QC
      - Fail-closed PinnedPolicy check before activating NextEpoch[v]
      - Single-file DELETE/FULL SQLite + 2-phase precommit_intents + mTLS witnesses
    """

    def __init__(
        self,
        validator_id: str,
        genesis_epoch: int,
        pinned_rosters: Dict[int, Roster],
        keyring: Ed25519Keyring,
        db_path: Path,
        fence: PinnedMTLSWitnessClient,
        unlock_enabled: bool = True,
        timeout_duration_s: float = 0.30,
        clock: Callable[[], float] = time.monotonic,
        timeout_floor_s: Optional[float] = None,
        bootstrap_registration: bool = False,
    ) -> None:
        if genesis_epoch not in pinned_rosters:
            raise SignerRejection("GenesisEpoch not in PinnedPolicy")
        # Change 29: the lowest base timeout this signer accepts; by default the configured one.
        floor_s = float(timeout_duration_s if timeout_floor_s is None else timeout_floor_s)
        if not (math.isfinite(floor_s) and 0.0 < floor_s <= timeout_duration_s):
            raise SignerRejection("Timeout floor must be positive and at most the base timeout")
        self.timeout_floor_s = floor_s
        self.bootstrap_registration = bootstrap_registration      # change 30
        self.validator_id = validator_id
        self.genesis_epoch = genesis_epoch
        self.pinned_rosters = pinned_rosters
        self.keyring = keyring
        self.db_path = db_path
        self.fence = fence
        self.unlock_enabled = unlock_enabled
        self.timeout_duration_s = timeout_duration_s
        self._clock = clock                       # change 18 (F2): the only clock timeouts are decided on

        self._closed = False
        self.startup_waits: int = 0                  # change 23: times the start-up check was repeated (set by the opener)
        self._lockfile = db_path.with_suffix(".lock")
        self._lock_fd = open(self._lockfile, "a+")
        try:
            fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._lock_fd.close()
            raise SignerRejection("Dual-process flock contention") from exc
        # Change 22: the lock above is on a file named after the path, so a second name for the
        # same database (a symbolic link, a hard link) got past it. This one is on the database
        # file itself. flock and SQLite's own (fcntl) locks do not interact on a local file
        # system. The descriptor stays open until close(): closing any descriptor of a file
        # drops the process's fcntl locks on it, SQLite's included.
        self._db_fd = open(db_path, "ab")           # creates an empty file, which SQLite takes for a new database
        try:
            fcntl.flock(self._db_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._db_fd.close()
            fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_UN)
            self._lock_fd.close()
            raise SignerRejection("Dual-process flock contention: the database is open under another name") from exc

        self._conn = sqlite3.connect(str(db_path), isolation_level=None)
        self._conn.executescript(SIGNER_SCHEMA)
        if self._conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
            raise SignerRejection("SQLite journal_mode != delete")

        self.height: int = 0
        self.epoch: int = genesis_epoch
        self.roster: Roster = pinned_rosters[genesis_epoch]
        self.locked_val: Any = LOCKED_UNKNOWN
        self.locked_round: int = -2
        self.r_max_signed: int = -1
        self.min_new_signing_round: int = 0
        self.quarantined: bool = True
        self.continuity_undecided: bool = False                      # change 23: too few witnesses answered at start-up
        self.recovery_wait_diagnostic: Optional[Dict[str, Any]] = None   # change 35: RECOVERY_WAIT_EXACT_TARGET
        self._step_started: Dict[Tuple[int, int, str], float] = {}
        self._latest_round_started: Tuple[int, int] = (-1, -1)      # (height, round) of the newest step clock
        self._pending: Optional[PendingAttempt] = None              # change 17: the request the witnesses have yet to back
        self.resumed_request: bool = False                           # change 25: start-up found a journalled request
        self.duplicate_detected: bool = False                        # change 34: another live copy split the witnesses
        self.committed_chain: Dict[int, Tuple[int, int, str, QuorumCert]] = {}
        self.attest_ms: List[float] = []
        self._startup_reconstruct()

    def close(self) -> None:
        if self._closed:                             # a second close is harmless
            return
        self._closed = True
        try:
            self._conn.close()
        finally:
            try:
                fcntl.flock(self._db_fd.fileno(), fcntl.LOCK_UN)
                self._db_fd.close()
            finally:
                try:
                    fcntl.flock(self._lock_fd.fileno(), fcntl.LOCK_UN)
                finally:
                    self._lock_fd.close()

    def start_step_clock(self, height: int, round_num: int, step: str) -> None:
        """Change 18 (F2). The start of a step is read from the signer's own clock; the caller
        cannot supply or backdate it. Clocks start only at the signer's height and never for a
        round below one already started, and only the newest round can time out: starting a
        later round early forfeits the timeouts of the earlier ones, so no time can be banked."""
        if step not in ("PROPOSE", "PREVOTE"):
            raise SignerRejection("Step clock refused: only the propose and prevote steps time out")
        if height != self.height:
            raise SignerRejection("Step clock refused: not the signer's height")
        if (height, round_num) < self._latest_round_started:
            raise SignerRejection("Step clock refused: a later round has already started")
        if step == "PREVOTE" and self._lookup_slot(round_num, "PREVOTE") is None:
            # The prevote step begins when this validator has prevoted. Started together with
            # the propose step it would yield the Nil precommit after one timeout instead of two.
            raise SignerRejection("Step clock refused: the prevote step begins with this validator's prevote")
        self._step_started.setdefault((height, round_num, step), self._clock())
        self._latest_round_started = (height, round_num)

    def set_timeout_base(self, base_s: float) -> float:
        """Change 29. Set the base timeout, never below this signer's floor. Returns the base."""
        b = float(base_s)
        if not math.isfinite(b):
            raise SignerRejection("Timeout base must be finite")
        self.timeout_duration_s = max(self.timeout_floor_s, b)
        return self.timeout_duration_s

    def _verify_timeout(self, ev: TimeoutEvidence, exp_r: int, exp_step: str) -> None:
        key = (self.height, exp_r, exp_step)
        if ev.round_num != exp_r or ev.step != exp_step or key not in self._step_started:
            raise SignerRejection("TimeoutEvidence mismatch or clock not started")
        if (self.height, exp_r) != self._latest_round_started:
            raise SignerRejection("Timeout refused: a later round has already started")
        # Change 18 (F2): elapsed time comes from the signer's clock. ev.observed_mono_s is the
        # caller's claim and is not used. Compare with the deadline, not a difference of floats.
        if self._clock() < self._step_started[key] + round_timeout(self.timeout_duration_s, exp_r):
            raise SignerRejection("Timeout duration not elapsed")

    def verify_qc_for_roster(
        self, roster: Roster, qc: QuorumCert, exp_h: int, exp_r: int, exp_kind: str, exp_val: str
    ) -> None:
        if (qc.domain, qc.epoch, qc.height, qc.round_num, qc.kind, qc.value) != (
            roster.domain, roster.epoch, exp_h, exp_r, exp_kind, exp_val
        ) or exp_val == "Nil":
            raise SignerRejection("QC header mismatch")
        seen: Set[str] = set()
        for v in qc.votes:
            if v.signer in seen:
                raise SignerRejection("Duplicate signer in QC")
            if (v.domain, v.epoch, v.height, v.round_num, v.kind, v.value) != (
                qc.domain, qc.epoch, qc.height, qc.round_num, qc.kind, qc.value
            ) or not self.keyring.verify_hex(v.signer, v.body_bytes(), v.sig_hex):
                raise SignerRejection("Invalid vote in QC")
            seen.add(v.signer)
        if not roster.is_quorum(seen):
            raise SignerRejection("Product quorum not met")

    def verify_proposal(self, prop: SignedProposal, exp_h: int, exp_r: int) -> None:
        r = self.roster
        if (prop.domain, prop.epoch, prop.height, prop.round_num) != (r.domain, r.epoch, exp_h, exp_r):
            raise SignerRejection("Proposal domain/epoch/height/round mismatch")
        if not (isinstance(prop.value, str) and isinstance(prop.proposer, str) and isinstance(prop.sig_hex, str)
                and _is_int(prop.valid_round)):
            raise SignerRejection("Proposal field of the wrong type")      # change 12
        value_bytes = utf8_len(prop.value)
        if value_bytes is None or value_bytes > MAX_PROPOSAL_VALUE_LEN:
            raise SignerRejection("Proposal value is not UTF-8 text short enough for a witness to store")
        if not prop.value or prop.value == "Nil":
            raise SignerRejection("Empty/Nil proposal value")
        if prop.proposer != r.scheduled_proposer(exp_h, exp_r):
            raise SignerRejection("Non-scheduled proposer")
        if not self.keyring.verify_hex(prop.proposer, prop.body_bytes(), prop.sig_hex):
            raise SignerRejection("Invalid proposer Ed25519 signature")
        if prop.valid_round != -1:
            if not (0 <= prop.valid_round < exp_r) or prop.proof_qc is None:
                raise SignerRejection("Invalid valid_round")
            self.verify_qc_for_roster(r, prop.proof_qc, exp_h, prop.valid_round, "PREVOTE", prop.value)

    def _quarantine(self) -> None:
        self.locked_val, self.locked_round, self.quarantined = LOCKED_UNKNOWN, -2, True

    def _startup_reconstruct(self) -> None:
        # Change 25: a request is journalled (pending_requests) in the transaction that records
        # its intent, before any witness is asked. So one unresolved intent with its journal row
        # is a request to resume, whatever point the process stopped at. Anything else
        # unresolved (no journal row, a journal row without its intent, more than one) cannot
        # be explained, and quarantines.
        unresolved = [row[0] for row in self._conn.execute(
            "SELECT intent_id FROM precommit_intents WHERE resolved=0 ORDER BY intent_id")]
        journal = self._conn.execute(
            "SELECT intent_id, op, height, seq, max_round, lock_round, lock_val, op_digest, payload_json "
            "FROM pending_requests ORDER BY intent_id").fetchall()
        if [row[0] for row in journal] != unresolved or len(journal) > 1:
            self._quarantine()
            return

        # 1. Verify full committed height chain from h=0
        hc_rows = self._conn.execute(
            "SELECT height, epoch, round_num, value, next_epoch, commit_qc_json "
            "FROM height_commits ORDER BY height ASC"
        ).fetchall()
        cur_e = self.genesis_epoch
        for idx, (h, ep, r_num, val, next_ep, qc_json) in enumerate(hc_rows):
            if h != idx or ep != cur_e or ep not in self.pinned_rosters:
                self._quarantine()
                return
            if next_ep != next_epoch_from_value(val, ep) or next_ep not in self.pinned_rosters:
                self._quarantine()
                return
            try:
                qc = QuorumCert.from_dict(json.loads(qc_json))
                self.verify_qc_for_roster(self.pinned_rosters[ep], qc, h, r_num, "PRECOMMIT", val)
            except (SignerRejection, ValueError, KeyError):
                self._quarantine()
                return
            self.committed_chain[h] = (ep, r_num, val, qc)
            cur_e = next_ep

        active_h = len(hc_rows)
        active_roster = self.pinned_rosters[cur_e]

        # 2. Verify all signed_slots globally contiguous + verify active_h lock
        all_rows = self._conn.execute(
            "SELECT seq, epoch, height, round_num, kind, value, body_bytes, sig_hex, curr_qc_json "
            "FROM signed_slots ORDER BY seq ASC"
        ).fetchall()
        seqs = [r[0] for r in all_rows]
        if seqs and seqs != list(range(1, len(seqs) + 1)):
            self._quarantine()
            return
        local_seq = seqs[-1] if seqs else 0

        act_rows = [r for r in all_rows if r[2] == active_h]
        local_max_r = max((r[3] for r in act_rows), default=-1)
        pcs: List[Tuple[int, str]] = []
        for _seq, ep, h, r_num, kind, val, body, sig, curr_qc_json in all_rows:
            if not self.keyring.verify_hex(self.validator_id, body, sig):
                self._quarantine()
                return
            if h == active_h:
                if ep != cur_e:
                    self._quarantine()
                    return
                if kind == "PRECOMMIT" and val != "Nil":
                    if not curr_qc_json:
                        self._quarantine()
                        return
                    try:
                        self.verify_qc_for_roster(
                            active_roster, QuorumCert.from_dict(json.loads(curr_qc_json)),
                            active_h, r_num, "PREVOTE", val,
                        )
                    except (SignerRejection, ValueError, KeyError):
                        self._quarantine()
                        return
                    pcs.append((r_num, val))

        if not pcs:
            rec_val, rec_round, rec_str = NIL, -1, "Nil"
        else:
            max_r = max(r for r, _ in pcs)
            at_max = {(v, r) for r, v in pcs if r == max_r}
            if len(at_max) != 1:
                self._quarantine()
                return
            rec_val, rec_round = next(iter(at_max))
            rec_str = rec_val

        # Change 30: a database that has signed nothing, committed nothing and journalled nothing
        # registers its key on every witness before anything else, and records that only once
        # all four have stored it. Until then the start-up is undecided, as with too few answers.
        reg_row = self._conn.execute("SELECT digest FROM key_registration WHERE id=1").fetchone()
        if reg_row is None and self.bootstrap_registration and not all_rows and not hc_rows and not journal:
            reg_digest = registration_digest(self.validator_id)
            try:
                self.fence.register_key(self.validator_id, reg_digest)
            except WitnessShortfall:
                self.continuity_undecided = True
                self._quarantine()
                return
            except RegistrationRefused:
                self._quarantine()                   # final: the key already has a history
                return
            self._conn.execute("INSERT INTO key_registration (id, digest) VALUES (1, ?)", (reg_digest,))
            reg_row = (reg_digest,)

        # Change 24: the witnesses also hold the digest of the last operation they backed.
        if act_rows:
            local_digest = vote_digest(bytes(act_rows[-1][6]))
        elif hc_rows:
            p_h, p_ep, _p_rn, p_val, p_next, _p_qc = hc_rows[-1]
            local_digest = advance_digest(self.pinned_rosters[p_ep].domain, p_ep, p_h, p_val, p_next, self.validator_id)
        elif reg_row is not None:
            local_digest = str(reg_row[0])            # change 30: registered, nothing signed yet
        else:
            local_digest = ""

        resumed: Optional[PendingAttempt] = None
        if journal:
            resumed = self._restore_pending(journal[0], active_h, cur_e, active_roster,
                                            local_seq, local_max_r, rec_round, rec_str)
            if resumed is None:
                self._quarantine()
                return
        try:
            # Positional on purpose: a fence need only take the arguments in this order.
            same = self.fence.verify_continuity(
                self.validator_id, active_h, local_seq, local_max_r, rec_round, rec_str, local_digest,
                None if resumed is None else (resumed.height, resumed.seq, resumed.max_round,
                                              resumed.lock_round, resumed.lock_val, resumed.op_digest))
        except WitnessShortfall as exc:
            # Change 23: too few witnesses answered. Nothing is decided and nothing may be signed;
            # the caller opens the signer again later (open_signer_when_witnesses_answer).
            self.recovery_wait_diagnostic = getattr(exc, "diagnostic", None)     # change 35
            self.continuity_undecided = True
            self._quarantine()
            return
        if not same:
            self._quarantine()
            return

        self.height = active_h
        self.epoch = cur_e
        self.roster = active_roster
        self.locked_val = rec_val
        self.locked_round = rec_round
        self.r_max_signed = local_max_r
        self.min_new_signing_round = local_max_r + 1 if local_max_r >= 0 else 0
        self.quarantined = False
        self._pending = resumed                      # change 25: the journalled request comes first, unchanged
        self.resumed_request = resumed is not None

    def _restore_pending(
        self, row: Tuple[Any, ...], active_h: int, cur_e: int, roster: Roster,
        local_seq: int, local_max_r: int, rec_round: int, rec_str: str,
    ) -> Optional[PendingAttempt]:
        """Change 25. The journalled request as a PendingAttempt, or None if it does not fit the
        state the signed slots give; the journal is then not to be trusted and the signer is
        quarantined. Nothing is taken on trust from the row: the request's numbers are checked
        against the slots, the digest against the bytes, and the certificates it carries are
        verified again."""
        intent_id, op, height, seq, mr, lr, lv, digest, payload_json = row
        try:
            pl = json.loads(payload_json)
            if op == "VOTE":
                body = bytes.fromhex(pl["body_hex"])
                rnd, kind, value, locks = pl["round"], pl["kind"], pl["value"], pl["update_lock"]
                unsigned = SignedVote(roster.domain, cur_e, active_h, rnd, kind, value, self.validator_id, "")
                ok = (
                    (pl["domain"], pl["epoch"], pl["height"]) == (roster.domain, cur_e, active_h)
                    and kind in ("PREVOTE", "PRECOMMIT") and _is_int(rnd) and rnd >= max(local_max_r, 0)
                    and isinstance(value, str) and isinstance(locks, bool)
                    and unsigned.body_bytes() == body and digest == vote_digest(body)
                    and (height, seq, mr) == (active_h, local_seq + 1, max(local_max_r, rnd)) and pl["new_mr"] == mr
                    and (lr, lv) == ((rnd, value) if locks else (rec_round, rec_str))
                    and self._conn.execute(
                        "SELECT 1 FROM signed_slots WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind=?",
                        (roster.domain, cur_e, active_h, rnd, kind)).fetchone() is None
                )
                if ok and locks:
                    ok = kind == "PRECOMMIT" and value != "Nil" and rnd > rec_round
                    self.verify_qc_for_roster(roster, QuorumCert.from_dict(json.loads(pl["curr_qc_json"])),
                                              active_h, rnd, "PREVOTE", value)
            elif op == "HEIGHT":
                next_e = next_epoch_from_value(pl["value"], cur_e)
                ok = (
                    (pl["old_h"], pl["old_e"], pl["next_e"]) == (active_h, cur_e, next_e) and next_e in self.pinned_rosters
                    and (height, seq, mr, lr, lv) == (active_h + 1, local_seq, -1, -1, "Nil")
                    and digest == advance_digest(roster.domain, cur_e, active_h, pl["value"], next_e, self.validator_id)
                )
                if ok:
                    self.verify_qc_for_roster(roster, QuorumCert.from_dict(json.loads(pl["commit_qc_json"])),
                                              active_h, pl["round"], "PRECOMMIT", pl["value"])
            else:
                ok = False
        except Exception:
            return None
        return self._attempt(intent_id, op, height, seq, mr, lr, lv, digest, pl) if ok else None

    def _ensure_active_member(self) -> None:
        if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
            raise QuarantineHalt("Quarantined")
        self._refuse_while_pending()
        if self.validator_id not in self.roster.all_validators:
            raise SignerRejection(f"Validator {self.validator_id} not in Epoch {self.epoch} roster")

    def _refuse_while_pending(self) -> None:
        """Change 17: while a request awaits its witnesses, no other vote or advance is begun."""
        if self._pending is not None:
            raise WitnessShortfall("An earlier request still awaits its witnesses: settle_pending() comes first")

    def pending_attempt(self) -> Optional[Tuple[int, int, int, int, str]]:
        """The witness request still to be backed, as (height, seq, max_round, lock_round,
        lock_val), or None."""
        a = self._pending
        return None if a is None else (a.height, a.seq, a.max_round, a.lock_round, a.lock_val)

    def settle_pending(self) -> Tuple[str, Any, Optional[QuorumCert]]:
        """Change 17. Send the request the witnesses did not back once more, unchanged. When
        they back it, record what it was for and return ("VOTE", the signed vote, the
        certificate behind a new lock or None) or ("HEIGHT", (height, epoch), None). Raises
        WitnessShortfall while they still do not, and SignerRejection if nothing is pending."""
        a = self._pending
        if a is None:
            raise SignerRejection("No request awaits its witnesses")
        self._attest(a)
        return self._record(a)

    def _lookup_slot(self, round_num: int, kind: str) -> Optional[Tuple[str, str]]:
        return self._conn.execute(
            "SELECT value, sig_hex FROM signed_slots "
            "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind=?",
            (self.roster.domain, self.epoch, self.height, round_num, kind),
        ).fetchone()

    def _retransmit_or_fence(self, round_num: int, kind: str, intended: str) -> Optional[SignedVote]:
        ex = self._lookup_slot(round_num, kind)
        if ex is None:
            if round_num < self.min_new_signing_round:
                raise SignerRejection(f"Post-crash fence: {round_num} <= r_max ({self.r_max_signed})")
            if round_num < self.r_max_signed:
                # Change 21: the spec has every honest action at the current round. A caller that
                # went back a round could otherwise take a lock below a round it has prevoted in.
                raise SignerRejection(f"Round order: no new vote in round {round_num}, this validator has voted in round {self.r_max_signed}")
            return None
        if ex[0] != intended:
            raise SignerRejection(f"Same-slot equivocation refused: {ex[0]} vs {intended}")
        return SignedVote(self.roster.domain, self.epoch, self.height, round_num, kind, ex[0], self.validator_id, ex[1])

    def _lock_refusal(self, round_num: int, prop: SignedProposal) -> Optional[str]:
        """Why the lock rule forbids a prevote for this (already verified) proposal, or None."""
        if ((self.locked_val is NIL and self.locked_round == -1)
                or (self.locked_val == prop.value and self.locked_round >= 0)):
            return None
        if not self.unlock_enabled or prop.valid_round == -1 or prop.proof_qc is None:
            return "Unlock proof missing or disabled"
        if not (self.locked_round <= prop.valid_round < round_num):
            return "Unlock proof violates r_l <= vr < r"
        try:
            self.verify_qc_for_roster(self.roster, prop.proof_qc, self.height, prop.valid_round, "PREVOTE", prop.value)
        except SignerRejection as exc:
            return str(exc)
        return None

    def sign_prevote_value(self, round_num: int, prop: SignedProposal) -> SignedVote:
        self._ensure_active_member()
        self.verify_proposal(prop, self.height, round_num)
        re = self._retransmit_or_fence(round_num, "PREVOTE", prop.value)
        if re is not None:
            return re
        refusal = self._lock_refusal(round_num, prop)
        if refusal is not None:
            raise SignerRejection(refusal)
        return self._two_phase_vote(round_num, "PREVOTE", prop.value, prop, prop.proof_qc, None, False)

    def sign_prevote_nil_rejected(self, round_num: int, prop: SignedProposal) -> SignedVote:
        """Change 9, Tendermint's "else prevote nil": a valid proposal for this round that the
        lock rule forbids this validator to prevote is answered with a Nil prevote at once.
        The signer checks both halves itself: the proposal is real (scheduled proposer, valid
        signature, valid proof if any) and the lock rule refuses it. An acceptable proposal
        gets no Nil prevote here; that still needs timeout evidence."""
        self._ensure_active_member()
        self.verify_proposal(prop, self.height, round_num)
        if self._lock_refusal(round_num, prop) is None:
            raise SignerRejection("Proposal is acceptable: a Nil prevote needs timeout evidence")
        re = self._retransmit_or_fence(round_num, "PREVOTE", "Nil")
        if re is not None:
            return re
        return self._two_phase_vote(round_num, "PREVOTE", "Nil", None, None, None, False)

    def lock_proof(self) -> Tuple[int, Optional[QuorumCert]]:
        """Change 10: (round, prevote certificate) behind the current lock, for this validator to
        attach when it proposes its locked value; (-1, None) when it holds no lock."""
        if self.locked_val in (NIL, LOCKED_UNKNOWN) or self.locked_round < 0:
            return -1, None
        row = self._conn.execute(
            "SELECT qc_json FROM lock_history WHERE height=? AND epoch=? AND lock_round=? AND lock_val=? "
            "ORDER BY seq DESC LIMIT 1",
            (self.height, self.epoch, self.locked_round, str(self.locked_val)),
        ).fetchone()
        if row is None:
            return -1, None
        return self.locked_round, QuorumCert.from_dict(json.loads(row[0]))

    def verify_lock_cert(self, qc: QuorumCert) -> None:
        """Change 11: a prevote certificate relayed by a peer is kept only if it would pass as
        an unlock proof at the current height: this epoch and height, kind PREVOTE, a value
        that is not Nil, and a product quorum of valid, distinct signatures."""
        if qc.kind != "PREVOTE" or not _is_int(qc.round_num) or qc.round_num < 0 or not isinstance(qc.value, str):
            raise SignerRejection("Not a prevote certificate")
        self.verify_qc_for_roster(self.roster, qc, self.height, qc.round_num, "PREVOTE", qc.value)

    def sign_prevote_nil(self, round_num: int, ev: TimeoutEvidence) -> SignedVote:
        self._ensure_active_member()
        self._verify_timeout(ev, round_num, "PROPOSE")
        re = self._retransmit_or_fence(round_num, "PREVOTE", "Nil")
        if re is not None:
            return re
        return self._two_phase_vote(round_num, "PREVOTE", "Nil", None, None, None, False)

    def sign_precommit_and_lock(self, round_num: int, prop: SignedProposal, curr_qc: QuorumCert) -> SignedVote:
        self._ensure_active_member()
        self.verify_proposal(prop, self.height, round_num)
        self.verify_qc_for_roster(self.roster, curr_qc, self.height, round_num, "PREVOTE", prop.value)
        re = self._retransmit_or_fence(round_num, "PRECOMMIT", prop.value)
        if re is not None:
            return re
        if not (round_num > self.locked_round):
            raise SignerRejection("Lock round must strictly advance")
        pv_row = self._conn.execute(
            "SELECT value, proposal_json FROM signed_slots "
            "WHERE domain=? AND epoch=? AND height=? AND round_num=? AND kind='PREVOTE'",
            (self.roster.domain, self.epoch, self.height, round_num),
        ).fetchone()
        if pv_row is None:
            raise SignerRejection("Missing persisted local prevote")
        pv_val, pv_prop_json = pv_row
        if (self.locked_val is NIL and self.locked_round == -1) or (self.locked_val == prop.value and self.locked_round >= 0):
            if pv_val not in ("Nil", prop.value):
                raise SignerRejection("Precommit disagrees with local prevote")
        else:
            if pv_val != prop.value or not pv_prop_json or not self.unlock_enabled:
                raise SignerRejection("Nil-prevote backdoor unlock forbidden")
            p_old = SignedProposal.from_dict(json.loads(pv_prop_json))
            if p_old.proof_qc is None or not (self.locked_round <= p_old.valid_round < round_num):
                raise SignerRejection("Stage 1 unlock proof invalid at Stage 2")
            self.verify_qc_for_roster(self.roster, p_old.proof_qc, self.height, p_old.valid_round, "PREVOTE", prop.value)
        return self._two_phase_vote(round_num, "PRECOMMIT", prop.value, prop, prop.proof_qc, curr_qc, True)

    def sign_precommit_nil(self, round_num: int, ev: TimeoutEvidence) -> SignedVote:
        self._ensure_active_member()
        self._verify_timeout(ev, round_num, "PREVOTE")
        if self._lookup_slot(round_num, "PREVOTE") is None:
            raise SignerRejection("Nil precommit refused without persisted local prevote")
        re = self._retransmit_or_fence(round_num, "PRECOMMIT", "Nil")
        if re is not None:
            return re
        return self._two_phase_vote(round_num, "PRECOMMIT", "Nil", None, None, None, False)

    def _two_phase_vote(
        self, round_num: int, kind: str, value: str, prop: Optional[SignedProposal],
        prior_qc: Optional[QuorumCert], curr_qc: Optional[QuorumCert], update_lock: bool,
    ) -> SignedVote:
        unsigned = SignedVote(self.roster.domain, self.epoch, self.height, round_num, kind, value, self.validator_id, "")
        body = unsigned.body_bytes()

        new_lr = round_num if update_lock else self.locked_round
        new_lv = value if update_lock else ("Nil" if self.locked_val is NIL else str(self.locked_val))
        new_mr = max(self.r_max_signed, round_num)
        next_seq = self._conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM signed_slots").fetchone()[0]

        payload = {
            "domain": unsigned.domain, "epoch": unsigned.epoch, "height": unsigned.height,
            "round": round_num, "kind": kind, "value": value, "body_hex": body.hex(),
            "proposal_json": json.dumps(prop.to_dict()) if prop else None,
            "prior_qc_json": json.dumps(prior_qc.to_dict()) if prior_qc else None,
            "curr_qc_json": json.dumps(curr_qc.to_dict()) if curr_qc else None,
            "update_lock": update_lock, "new_mr": new_mr,
        }
        attempt = self._journal("VOTE", (self.height, round_num, kind, value),
                                self.height, next_seq, new_mr, new_lr, new_lv, vote_digest(body), payload)
        t_attest = time.monotonic()
        self._attest(attempt)
        self.attest_ms.append(round((time.monotonic() - t_attest) * 1000.0, 1))
        del self.attest_ms[:-200]
        return self._record(attempt)[1]

    def _journal(
        self, op: str, intent: Tuple[int, int, str, str], height: int, seq: int, mr: int, lr: int, lv: str,
        digest: str, payload: Dict[str, Any],
    ) -> PendingAttempt:
        """Change 25. Record the intent and, in the same transaction, the request about to be
        made with everything needed to finish it. Only then is a witness asked. Whatever stops
        the process afterwards, the next start finds this request and repeats it unchanged."""
        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute("INSERT INTO precommit_intents (height, round_num, kind, value, resolved) VALUES (?, ?, ?, ?, 0)", intent)
            intent_id = cur.lastrowid
            cur.execute(
                "INSERT INTO pending_requests "
                "(intent_id, op, height, seq, max_round, lock_round, lock_val, op_digest, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (intent_id, op, height, seq, mr, lr, lv, digest, json.dumps(payload, sort_keys=True)),
            )
            cur.execute("COMMIT")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK")
            raise
        return self._attempt(intent_id, op, height, seq, mr, lr, lv, digest, payload)

    def _attempt(
        self, intent_id: int, op: str, height: int, seq: int, mr: int, lr: int, lv: str, digest: str, payload: Dict[str, Any],
    ) -> PendingAttempt:
        finish = (lambda: self._finish_vote(intent_id, payload)) if op == "VOTE" else (lambda: self._finish_height(intent_id, payload))
        return PendingAttempt(intent_id, height, seq, mr, lr, lv, digest, finish)

    def _finish_vote(self, intent_id: int, pl: Dict[str, Any]) -> Tuple[str, Any, Optional[QuorumCert]]:
        """Runs after the witnesses backed the request, and again if recording it failed; after
        a restart it runs from the journalled payload, which is all it reads. Nothing else was
        signed in between (change 17), so the state the vote was checked against still holds.
        The signature is made here and not before: none exists, in memory or on disk, for a
        request the witnesses have not backed. One transaction records the slot, the lock,
        resolves the intent and removes the journal row."""
        body = bytes.fromhex(pl["body_hex"])
        sig = self.keyring.sign_hex(self.validator_id, body)
        signed = SignedVote(pl["domain"], pl["epoch"], pl["height"], pl["round"], pl["kind"], pl["value"], self.validator_id, sig)
        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute(
                "INSERT INTO signed_slots "
                "(domain, epoch, height, round_num, kind, value, body_bytes, sig_hex, proposal_json, prior_qc_json, curr_qc_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (signed.domain, signed.epoch, signed.height, signed.round_num, signed.kind, signed.value, body, sig,
                 pl["proposal_json"], pl["prior_qc_json"], pl["curr_qc_json"]),
            )
            if pl["update_lock"]:
                cur.execute(
                    "INSERT INTO lock_history (height, epoch, lock_round, lock_val, qc_json) VALUES (?, ?, ?, ?, ?)",
                    (signed.height, signed.epoch, signed.round_num, signed.value, pl["curr_qc_json"]),
                )
            cur.execute("UPDATE precommit_intents SET resolved=1 WHERE intent_id=?", (intent_id,))
            cur.execute("DELETE FROM pending_requests WHERE intent_id=?", (intent_id,))
            cur.execute("COMMIT")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK")
            raise

        self.r_max_signed = pl["new_mr"]
        if pl["update_lock"]:
            self.locked_val, self.locked_round = signed.value, signed.round_num
        return "VOTE", signed, (QuorumCert.from_dict(json.loads(pl["curr_qc_json"])) if pl["update_lock"] else None)

    def _finish_height(self, intent_id: int, pl: Dict[str, Any]) -> Tuple[str, Any, Optional[QuorumCert]]:
        """The height advance's counterpart of _finish_vote."""
        old_h, old_e, next_e = pl["old_h"], pl["old_e"], pl["next_e"]
        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute(
                "INSERT INTO height_commits (height, epoch, round_num, value, next_epoch, commit_qc_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (old_h, old_e, pl["round"], pl["value"], next_e, pl["commit_qc_json"]),
            )
            cur.execute("UPDATE precommit_intents SET resolved=1 WHERE intent_id=?", (intent_id,))
            cur.execute("DELETE FROM pending_requests WHERE intent_id=?", (intent_id,))
            cur.execute("COMMIT")
        except Exception:
            if self._conn.in_transaction:
                cur.execute("ROLLBACK")
            raise

        self.committed_chain[old_h] = (old_e, pl["round"], pl["value"], QuorumCert.from_dict(json.loads(pl["commit_qc_json"])))
        self.height = old_h + 1
        self.epoch = next_e
        self.roster = self.pinned_rosters[next_e]
        self.locked_val = NIL
        self.locked_round = -1
        self.r_max_signed = -1
        self.min_new_signing_round = 0
        return "HEIGHT", (self.height, self.epoch), None

    def _attest(self, attempt: PendingAttempt) -> None:
        """Changes 16, 17 and 24. Ask the witnesses to advance this validator's watermark.
        A vote is numbered with the next signed slot's sequence number and a height advance
        keeps the current one, as supplied: only a signature spends a number. With change 20
        (a witness never lets the number go down) a signer whose database is two or more
        signatures behind the witnesses is refused in every request it can make, a vote or an
        advance. With change 24 (the request names its operation by digest) one that is at
        the same state, or exactly one behind, is refused unless its request is for the very
        same vote or advance.
        From the moment the request is journalled it is the only new request this signer
        makes, until it is backed and recorded (_record). No signature exists for it before
        that. The same request, unchanged, is repeated by settle_pending, in this process or
        after a restart (change 25), so a witness that already recorded it sees a replay,
        never a second request under the same sequence number (F1), and no witness is ever
        ahead of the request being repeated. (The one other thing a signer may send while a
        request is pending is its last recorded operation, again, to a witness that is behind
        at start-up: change 27. That operation is older than the pending request.)"""
        self._pending = attempt
        if self.duplicate_detected:
            raise DuplicateSignerDetected("halted: another live copy of this key was detected (change 34)")
        try:
            self.fence.attest_advance(self.validator_id, attempt.height, attempt.seq,
                                      attempt.max_round, attempt.lock_round, attempt.lock_val, attempt.op_digest)
        except DuplicateSignerDetected:
            # Change 34 (O6): halt. The request stays journalled. A restarted process does not
            # reach it: its start-up check finds at most two witnesses holding its state (the
            # others hold the other copy's operation at the same sequence number), so it is
            # quarantined (exit code 3) until one copy is removed
            # (test_a_restarted_halted_copy_is_quarantined).
            self.duplicate_detected = True
            self._quarantine()
            raise

    def _record(self, attempt: PendingAttempt) -> Tuple[str, Any, Optional[QuorumCert]]:
        """The witnesses backed the request: sign and record what it was for. Only when that has
        been written does the request stop being pending; if writing fails, the request is
        still the one thing this signer sends, and settle_pending repeats it (a replay)."""
        result = attempt.finish()
        self._pending = None
        return result

    def advance_height(self, round_num: int, value: str, commit_qc: QuorumCert) -> Tuple[int, int]:
        """Exact runtime enforcement of MAdvanceHeight from WovenP2_MultiHeightEpoch.tla."""
        if self.quarantined or self.locked_val is LOCKED_UNKNOWN:
            raise QuarantineHalt("Quarantined")
        self._refuse_while_pending()
        self.verify_qc_for_roster(self.roster, commit_qc, self.height, round_num, "PRECOMMIT", value)
        next_e = next_epoch_from_value(value, self.epoch)
        if next_e not in self.pinned_rosters:
            raise SignerRejection(f"Fail-closed: unpinned successor epoch {next_e} refused at height {self.height}")

        old_h, old_e, next_h = self.height, self.epoch, self.height + 1
        cur_seq = self._conn.execute("SELECT COALESCE(MAX(seq), 0) FROM signed_slots").fetchone()[0]

        payload = {"old_h": old_h, "old_e": old_e, "round": round_num, "value": value, "next_e": next_e,
                   "commit_qc_json": json.dumps(commit_qc.to_dict())}
        # Advance witness watermark strictly to (h+1, cur_seq, -1, -1, "Nil")
        attempt = self._journal("HEIGHT", (old_h, round_num, "HEIGHT_ADVANCE", f"{value}:{next_e}"),
                                next_h, cur_seq, -1, -1, "Nil",
                                advance_digest(self.roster.domain, old_e, old_h, value, next_e, self.validator_id), payload)
        self._attest(attempt)
        return self._record(attempt)[1]


def open_signer_when_witnesses_answer(
    make: Callable[[], MultiHeightDurableSigner], retry_s: float, give_up_at: float,
    sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
) -> MultiHeightDurableSigner:
    """Change 23. Open the signer. While too few witnesses answer for its start-up check to be
    decided, close it, wait retry_s and open it again, until give_up_at. A check that was
    decided, either way, is final: a mismatch is never waited out.
    Change 35: each retry of an exact-target wait writes its diagnostic (RECOVERY_WAIT_EXACT_TARGET)
    as one JSON line to stderr. Running out of time grants nothing: the signer stays quarantined."""
    pause = max(retry_s, 0.05)                       # never a busy loop, whatever the configured timeout
    waits = 0
    signer = make()
    while signer.quarantined and signer.continuity_undecided and clock() + pause <= give_up_at:
        diagnostic = getattr(signer, "recovery_wait_diagnostic", None)
        if diagnostic is not None:
            print(json.dumps(diagnostic, sort_keys=True), file=sys.stderr, flush=True)
        signer.close()
        sleep(pause)
        waits += 1
        signer = make()
    signer.startup_waits = waits
    return signer


# =============================================================================
# 6. LIVE MULTI-PROCESS VALIDATOR NODE DAEMON (PINNED mTLS PEER MESH)
# =============================================================================

PEER_MSG_MAX = 262144


class PeerTransport:
    """Change 33 (O11). One pinned TLS connection per peer, reused for every message. Before,
    every message to every peer opened its own TCP connection and TLS 1.3 handshake, which is
    most of the about 1 s a height took on the loopback testnet. Each connection is checked
    against the peer's pinned certificate hash when it is opened, exactly as before. Delivery
    stays best effort: a send that fails drops the connection and is tried once more on a fresh
    one (the peer may have restarted); a fresh connection that fails is not retried. A message
    written into a connection the peer has already closed can be lost without an error; the
    node's rebroadcast every 0.2 s covers that, as it covered failed connections before."""

    def __init__(self, peers: Dict[str, Tuple[str, int, str]], ctx: ssl.SSLContext,
                 connect_timeout_s: float = 0.3, io_timeout_s: float = 0.5) -> None:
        self._peers = peers
        self._ctx = ctx
        self.connect_timeout_s = connect_timeout_s
        self.io_timeout_s = io_timeout_s
        self._links: Dict[str, Any] = {}
        self._lock = threading.Lock()
        self.connects = 0                  # TLS connections opened that passed the pin check
        self.send_failures = 0

    def _connect(self, peer_id: str) -> Optional[Any]:
        host, port, pin = self._peers[peer_id]
        raw = socket.create_connection((host, port), timeout=self.connect_timeout_s)
        try:
            raw.settimeout(self.io_timeout_s)
            ssock = self._ctx.wrap_socket(raw, server_hostname=host)
        except BaseException:
            raw.close()
            raise
        der = ssock.getpeercert(binary_form=True)
        if not der or not hmac.compare_digest(hashlib.sha256(der).hexdigest(), pin):
            ssock.close()
            return None
        self.connects += 1
        return ssock

    def _drop(self, peer_id: str) -> None:
        s = self._links.pop(peer_id, None)
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def send(self, peer_id: str, data: bytes) -> bool:
        """True if the bytes were handed to an open, pinned connection to the peer."""
        with self._lock:
            for _ in range(2):
                s = self._links.get(peer_id)
                fresh = s is None
                if fresh:
                    try:
                        s = self._connect(peer_id)
                    except (ssl.SSLError, OSError):
                        return False
                    if s is None:
                        return False
                    self._links[peer_id] = s
                try:
                    s.sendall(data)
                    return True
                except (ssl.SSLError, OSError):
                    self.send_failures += 1
                    self._drop(peer_id)
                    if fresh:
                        return False
            return False

    def close(self) -> None:
        with self._lock:
            for peer_id in list(self._links):
                self._drop(peer_id)


def read_peer_lines(recv: Callable[[int], bytes], max_len: int = PEER_MSG_MAX) -> Any:
    """Change 33 (O11). Yield each newline-terminated message of one peer connection, in order,
    until the connection closes. Stops (and the caller closes the connection) once more than
    max_len bytes arrive without a newline. A last fragment without a newline is dropped: every
    sender ends each message with one."""
    buf = b""
    while True:
        chunk = recv(65536)
        if not chunk:
            return
        buf += chunk
        while True:
            i = buf.find(b"\n")
            if i < 0:
                break
            line, buf = buf[:i], buf[i + 1:]
            if line:
                yield line
        if len(buf) > max_len:
            return


def run_validator_node(cfg_path: str) -> int:
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    vid: str = cfg["validator_id"]
    all_vids = tuple(cfg["all_validators"])
    kr = Ed25519Keyring(all_vids)
    pinned_rosters = {int(k): Roster.from_dict(v) for k, v in cfg["pinned_rosters"].items()}
    genesis_epoch = int(cfg["genesis_epoch"])
    target_heights = int(cfg["target_heights"])
    height_values: Dict[int, str] = {int(k): v for k, v in cfg["height_values"].items()}
    byzantine_equivocate: bool = bool(cfg.get("byzantine_equivocate", False))
    timeout_s: float = float(cfg.get("timeout_s", 0.30))
    status_path = Path(cfg["status_path"])
    # Change 29: both options are absent unless a harness sets them.
    adaptive_cfg: Optional[Dict[str, Any]] = cfg.get("adaptive_timeout")
    net_delay: Optional[Dict[str, Any]] = cfg.get("net_delay")
    estimator: Optional[AdaptiveTimeoutEstimator] = None
    if adaptive_cfg is not None:
        estimator = AdaptiveTimeoutEstimator(
            timeout_s, float(adaptive_cfg["ceiling_s"]), eps=float(adaptive_cfg.get("eps", 0.05)),
            alpha=float(adaptive_cfg.get("alpha", 0.125)), warmup=int(adaptive_cfg.get("warmup", 4)))

    wit_eps = tuple(WitnessEndpoint(**ep) for ep in cfg["witness_endpoints"])
    fence = PinnedMTLSWitnessClient(
        wit_eps, Path(cfg["ca_crt"]), Path(cfg["node_crt"]), Path(cfg["node_key"]), production_mode=False
    )
    signer = open_signer_when_witnesses_answer(
        lambda: MultiHeightDurableSigner(
            vid, genesis_epoch, pinned_rosters, kr, Path(cfg["db_path"]), fence,
            unlock_enabled=True, timeout_duration_s=timeout_s,
            timeout_floor_s=None if adaptive_cfg is None else float(adaptive_cfg["floor_s"]),
            bootstrap_registration=bool(cfg.get("bootstrap_registration", True)),
        ),
        retry_s=timeout_s, give_up_at=time.monotonic() + float(cfg.get("max_runtime_s", 25.0)),
    )
    if signer.quarantined:
        status_path.write_text(json.dumps({"validator_id": vid, "quarantined": True,
                                           "witnesses_silent": signer.continuity_undecided,
                                           "recovery_wait": getattr(signer, "recovery_wait_diagnostic", None)}),
                                encoding="utf-8")
        signer.close()
        return 3

    # Pinned mTLS server + client contexts for peer-to-peer validator mesh
    peer_map: Dict[str, Tuple[str, int, str]] = {
        k: (v["host"], int(v["port"]), v["pin"]) for k, v in cfg["peers"].items()
    }
    valid_peer_pins: Set[str] = {p[2] for p in peer_map.values()}
    pin_to_vid: Dict[str, str] = {p[2]: k for k, p in peer_map.items()}
    axis_of: Dict[str, str] = {}
    for r_pin in pinned_rosters.values():
        axis_of.update({x: "W" for x in r_pin.warp})
        axis_of.update({x: "E" for x in r_pin.weft})
    delay_rng = random.Random(f"{net_delay.get('seed', 0)}:{vid}") if net_delay is not None else None
    delay_lock = threading.Lock()
    node_t0 = time.monotonic()

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(certfile=cfg["node_crt"], keyfile=cfg["node_key"])
    srv_ctx.load_verify_locations(cafile=cfg["ca_crt"])
    srv_ctx.verify_mode = ssl.CERT_REQUIRED

    cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cli_ctx.load_verify_locations(cafile=cfg["ca_crt"])
    cli_ctx.load_cert_chain(certfile=cfg["node_crt"], keyfile=cfg["node_key"])
    cli_ctx.check_hostname = False
    cli_ctx.verify_mode = ssl.CERT_REQUIRED

    inbox: queue.Queue = queue.Queue()
    stop_evt = threading.Event()
    metrics = {"msgs_sent": 0, "bytes_sent": 0, "timeouts": 0, "round_skips": 0, "commit_latencies_ms": [], "fail_closed_halted": False,
               "startup_waits": signer.startup_waits, "resumed_requests": int(signer.resumed_request)}

    class PeerHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(1.0)
            try:
                ssock = srv_ctx.wrap_socket(self.request, server_side=True)
            except (ssl.SSLError, OSError):
                return
            sender: Optional[str] = None
            try:
                der = ssock.getpeercert(binary_form=True)
                if not der or hashlib.sha256(der).hexdigest() not in valid_peer_pins:
                    return
                sender = pin_to_vid.get(hashlib.sha256(der).hexdigest())
                # Change 33 (O11): the connection stays open and carries every message the peer
                # sends, one per line, until the peer closes it.
                ssock.settimeout(None)
                for line in read_peer_lines(ssock.recv):
                    try:
                        got = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        return
                    if net_delay is not None and delay_rng is not None:
                        # Change 29 (harness only): hand the message over after the injected one-way
                        # delay. A timer per message, so one delayed message holds up no other.
                        with delay_lock:
                            u = delay_rng.random()
                        t = threading.Timer(injected_delay_s(net_delay, axis_of.get(sender or ""), axis_of.get(vid),
                                                             time.monotonic() - node_t0, u), inbox.put, args=(got,))
                        t.daemon = True
                        t.start()
                    else:
                        inbox.put(got)
            except (ssl.SSLError, OSError):
                return
            finally:
                try:
                    ssock.close()
                except OSError:
                    pass

    class PeerSrv(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    my_port = int(cfg["my_port"])
    srv = PeerSrv(("127.0.0.1", my_port), PeerHandler)
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    transport = PeerTransport(peer_map, cli_ctx)        # change 33 (O11)

    def send_one(peer_id: str, msg: Dict[str, Any]) -> None:
        raw_bytes = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        if transport.send(peer_id, raw_bytes):
            metrics["msgs_sent"] += 1
            by_type = metrics.setdefault("sent_by_type", {})
            by_type[msg.get("type", "?")] = by_type.get(msg.get("type", "?"), 0) + 1
            metrics["bytes_sent"] += len(raw_bytes)
        metrics["peer_connects"] = transport.connects

    def bcast(msg: Dict[str, Any]) -> None:
        inbox.put(msg)
        for pid in peer_map:
            if pid != vid:
                send_one(pid, msg)

    cur_round = 0

    def write_status() -> None:
        commits_out = {
            str(h): {
                "epoch": ep, "round": rn, "value": val,
                "signers": sorted(v.signer for v in qc.votes),
            }
            for h, (ep, rn, val, qc) in signer.committed_chain.items()
        }
        signed_by_epoch: Dict[str, int] = {}
        for s_ep, s_n in signer._conn.execute("SELECT epoch, COUNT(*) FROM signed_slots GROUP BY epoch"):
            signed_by_epoch[str(s_ep)] = int(s_n)
        tmp_p = status_path.with_suffix(".tmp")
        tmp_p.write_text(json.dumps({
            "validator_id": vid, "height": signer.height, "epoch": signer.epoch, "round": cur_round,
            "quarantined": signer.quarantined, "commits": commits_out, "metrics": metrics,
            "signed_by_epoch": signed_by_epoch,
            "attest_ms": signer.attest_ms,
        }, sort_keys=True), encoding="utf-8")
        tmp_p.replace(status_path)

    # State stores for consensus messages
    proposals: Dict[Tuple[int, int, int], SignedProposal] = {}
    prevotes: Dict[Tuple[int, int, int, str], Dict[str, SignedVote]] = {}
    precommits: Dict[Tuple[int, int, int, str], Dict[str, SignedVote]] = {}
    commit_certs: Dict[int, Tuple[int, int, str, QuorumCert]] = {
        h: v for h, v in signer.committed_chain.items()
    }
    sent_props: Dict[Tuple[int, int, int], SignedProposal] = {}
    sent_votes: Dict[Tuple[int, int, int, str], SignedVote] = {}
    # Change 11: (epoch, height) -> the newest prevote certificate known for that height.
    lock_certs: Dict[Tuple[int, int], QuorumCert] = {}

    def learn_lock_cert(qc: Optional[QuorumCert]) -> None:
        """Keep a prevote certificate for the current height if it is newer than the one held
        and the signer verifies it. Knowing a certificate never locks this validator; it only
        decides what the validator proposes."""
        if qc is None or (qc.epoch, qc.height) != (signer.epoch, signer.height):
            return
        held = lock_certs.get((qc.epoch, qc.height))
        if held is not None and qc.round_num <= held.round_num:
            return
        try:
            signer.verify_lock_cert(qc)
        except SignerRejection:
            return
        lock_certs[(qc.epoch, qc.height)] = qc
        metrics["lock_certs_learned"] = metrics.get("lock_certs_learned", 0) + 1

    learn_lock_cert(signer.lock_proof()[1])      # a lock that survived a restart

    # Change 29: when each proposal and vote was processed, and the rounds already measured.
    arrived: Dict[Tuple[Any, ...], float] = {}
    measured: Set[Tuple[str, int, int]] = set()

    def measure(channel: str, sample_s: float) -> None:
        if estimator is None:
            return
        estimator.observe(channel, sample_s)
        metrics["timeout_base_s"] = round(signer.set_timeout_base(estimator.base_s()), 4)
        metrics["timeout_samples"] = metrics.get("timeout_samples", 0) + 1

    cur_round = max(0, signer.min_new_signing_round)
    step = "PROPOSE"
    sign_retry_at = 0.0      # change 16: after a witness shortfall, nothing is signed before this time
    pending_cause = ""       # what the request awaiting its witnesses is counted as once it is backed
    height_start_s = time.monotonic()

    def shortfall(what: str, exc: Exception, cause: str = "") -> None:
        """Change 16: too few witnesses answered and nothing was signed. The signer keeps the
        request (change 17); step 3a repeats it after one base timeout."""
        nonlocal sign_retry_at, pending_cause
        metrics["last_reject"] = f"{what}: {exc}"
        metrics["sign_retries"] = metrics.get("sign_retries", 0) + 1
        sign_retry_at = time.monotonic() + timeout_s
        if cause:
            pending_cause = cause

    def entered_next_height(old_h: int, old_ep: int) -> None:
        """The signer has advanced past old_h: start round 0 of the new height."""
        nonlocal cur_round, step, height_start_s
        lock_certs.pop((old_ep, old_h), None)
        for a_key in [k for k in arrived if k[2] <= old_h]:
            del arrived[a_key]
        metrics["commit_latencies_ms"].append(round((time.monotonic() - height_start_s) * 1000.0, 2))
        cur_round = 0
        step = "PROPOSE"
        height_start_s = time.monotonic()
        signer.start_step_clock(signer.height, cur_round, "PROPOSE")
        write_status()
        sys.stdout.write(f"HEIGHT_COMMITTED {old_h}\n")
        sys.stdout.flush()
    last_rebcast_s = 0.0
    rebcast_tick = 0
    signer.start_step_clock(signer.height, cur_round, "PROPOSE")
    write_status()

    signal.signal(signal.SIGTERM, lambda *_: stop_evt.set())
    deadline = time.monotonic() + float(cfg.get("max_runtime_s", 25.0))
    exit_code = 0

    try:
        while not stop_evt.is_set() and time.monotonic() < deadline:
            if signer.duplicate_detected:
                # Change 34 (O6): another live copy of this key split the witnesses. Stop, and say
                # so: an operator has to remove one copy. Nothing more is signed by this process.
                metrics["duplicate_signer_halted"] = True
                write_status()
                sys.stdout.write(f"DUPLICATE_SIGNER_HALT {signer.height}\n")
                sys.stdout.flush()
                exit_code = 4
                break
            now = time.monotonic()
            h, ep, roster = signer.height, signer.epoch, signer.roster
            is_member = vid in roster.all_validators

            # 1. Propose (or Byzantine equivocate) if scheduled
            if h < target_heights and not metrics["fail_closed_halted"] and is_member:
                if byzantine_equivocate:
                    if (ep, h, cur_round) not in sent_props:
                        # Equivocate: send two conflicting proposals + conflicting Ed25519 votes
                        for idx, pid in enumerate(peer_map):
                            fake_val = "BYZ_FORK_X" if idx % 2 == 0 else "BYZ_FORK_Y"
                            for kind in ("PREVOTE", "PRECOMMIT"):
                                bv = SignedVote(roster.domain, ep, h, cur_round, kind, fake_val, vid, "")
                                bv = SignedVote(roster.domain, ep, h, cur_round, kind, fake_val, vid, kr.sign_hex(vid, bv.body_bytes()))
                                send_one(pid, {"type": "VOTE", "payload": bv.to_dict()})
                        sent_props[(ep, h, cur_round)] = SignedProposal(roster.domain, ep, h, cur_round, "BYZ", -1, None, vid, "")
                else:
                    if step == "PROPOSE" and roster.scheduled_proposer(h, cur_round) == vid and (ep, h, cur_round) not in sent_props:
                        # Changes 10 and 11: propose the value of the newest prevote certificate
                        # known (this validator's own lock or one relayed to it) with the
                        # certificate, so validators locked on another value may vote for it.
                        val, valid_round, proof = choose_proposal(
                            height_values[h], cur_round, signer.locked_val, lock_certs.get((ep, h)))
                        p = SignedProposal(roster.domain, ep, h, cur_round, val, valid_round, proof, vid, "")
                        p = SignedProposal(roster.domain, ep, h, cur_round, val, valid_round, proof, vid, kr.sign_hex(vid, p.body_bytes()))
                        sent_props[(ep, h, cur_round)] = p
                        bcast({"type": "PROPOSAL", "payload": p.to_dict()})

            # 2. Drain inbox messages
            drained = 0
            while drained < 64:
                try:
                    msg = inbox.get(timeout=0.02)
                except queue.Empty:
                    break
                drained += 1
                try:
                    mtype = msg.get("type")
                    pl = msg.get("payload")
                    if mtype == "PROPOSAL":
                        p = SignedProposal.from_dict(pl)
                        if p.epoch == signer.epoch and p.height == signer.height:
                            try:
                                signer.verify_proposal(p, p.height, p.round_num)
                                proposals.setdefault((p.epoch, p.height, p.round_num), p)
                                if estimator is not None:
                                    arrived.setdefault(("P", p.epoch, p.height, p.round_num), time.monotonic())
                                learn_lock_cert(p.proof_qc)
                            except SignerRejection:
                                pass
                    elif mtype == "VOTE":
                        v = SignedVote.from_dict(pl)
                        # Change 13: only a vote that could stand in a certificate is stored.
                        if vote_fits_certificate(v, pinned_rosters) and kr.verify_hex(v.signer, v.body_bytes(), v.sig_hex):
                            bucket = prevotes if v.kind == "PREVOTE" else precommits
                            bucket.setdefault((v.epoch, v.height, v.round_num, v.value), {})[v.signer] = v
                            if estimator is not None:
                                arrived.setdefault((v.kind, v.epoch, v.height, v.round_num, v.value, v.signer), time.monotonic())
                        if msg.get("lock_cert") is not None:
                            learn_lock_cert(QuorumCert.from_dict(msg["lock_cert"]))
                    elif mtype == "COMMIT_CERT":
                        qc = QuorumCert.from_dict(pl)
                        if qc.epoch in pinned_rosters:
                            try:
                                signer.verify_qc_for_roster(pinned_rosters[qc.epoch], qc, qc.height, qc.round_num, "PRECOMMIT", qc.value)
                                commit_certs.setdefault(qc.height, (qc.epoch, qc.round_num, qc.value, qc))
                            except SignerRejection:
                                pass
                except Exception:
                    # Change 12: whatever a peer's message raises while it is parsed or checked,
                    # the message is dropped and counted. Nothing here signs or votes, and the
                    # tests and campaigns assert the count is zero when no such message is sent.
                    metrics["malformed_msgs"] = metrics.get("malformed_msgs", 0) + 1

            # 2b. Round skip: join the highest round that provably holds an honest validator
            if h < target_heights and not metrics["fail_closed_halted"] and is_member and not byzantine_equivocate:
                round_signers: Dict[int, Set[str]] = {}
                for bucket in (prevotes, precommits):
                    for (vep, vh, vrn, _vval), vmap in bucket.items():
                        if vep == ep and vh == h:
                            round_signers.setdefault(vrn, set()).update(vmap.keys())
                target = skip_target_round(cur_round, round_signers, roster)
                if target is not None:
                    cur_round = target
                    step = "PROPOSE"
                    signer.start_step_clock(h, cur_round, "PROPOSE")
                    metrics["round_skips"] += 1

            # 3a. Change 17: a request the witnesses did not back is repeated unchanged, and nothing
            # else is signed until they back it. Once they do, the vote (or the new height) is
            # taken up exactly as if the first call had returned it.
            if signer.pending_attempt() is not None and not metrics["fail_closed_halted"]:
                if time.monotonic() >= sign_retry_at:
                    try:
                        what, settled, lock_qc = signer.settle_pending()
                    except WitnessShortfall as exc:
                        shortfall(f"h={h} r={cur_round} repeat", exc)
                    else:
                        metrics["repeats_backed"] = metrics.get("repeats_backed", 0) + 1
                        if what == "HEIGHT":
                            # The certificate behind an advance resumed after a restart was in the
                            # memory of the process that journalled it. Take it back from the signer:
                            # the validators that are still at this height need it re-sent.
                            commit_certs.setdefault(h, signer.committed_chain[h])
                            entered_next_height(h, ep)
                        else:
                            sent_votes[(settled.epoch, settled.height, settled.round_num, settled.kind)] = settled
                            vote_msg: Dict[str, Any] = {"type": "VOTE", "payload": settled.to_dict()}
                            if lock_qc is not None:
                                learn_lock_cert(lock_qc)
                                vote_msg["lock_cert"] = lock_qc.to_dict()
                            bcast(vote_msg)
                            if pending_cause == "timeout":
                                metrics["timeouts"] += 1
                            elif pending_cause == "nil_on_reject":
                                metrics["nil_on_reject"] = metrics.get("nil_on_reject", 0) + 1
                            if (settled.epoch, settled.height) == (ep, h) and settled.round_num > cur_round:
                                # Change 25: only after a restart. The journalled vote is for a later
                                # round than the one this node restarted in (it had skipped ahead).
                                # A prevote is taken up just below; after a precommit the next round begins.
                                step = "PROPOSE"
                                if settled.kind == "PREVOTE":
                                    cur_round = settled.round_num
                                else:
                                    cur_round = settled.round_num + 1
                                    signer.start_step_clock(h, cur_round, "PROPOSE")
                            # A round skip may have moved this node on; the vote is then only sent.
                            if (settled.epoch, settled.height, settled.round_num) == (ep, h, cur_round):
                                if settled.kind == "PREVOTE" and step == "PROPOSE":
                                    step = "PREVOTE"
                                    signer.start_step_clock(h, cur_round, "PREVOTE")
                                elif settled.kind == "PRECOMMIT" and step == "PREVOTE":
                                    if settled.value == "Nil":
                                        cur_round += 1
                                        step = "PROPOSE"
                                        signer.start_step_clock(h, cur_round, "PROPOSE")
                                    else:
                                        step = "PRECOMMIT"
                        pending_cause = ""
                        continue

            # 3. Check certified commit (from local precommit QC OR peer COMMIT_CERT) for current height
            if h < target_heights and not metrics["fail_closed_halted"] and signer.pending_attempt() is None:
                matched_commit: Optional[Tuple[int, str, QuorumCert]] = None
                if h in commit_certs and commit_certs[h][0] == ep:
                    _, c_rn, c_val, c_qc = commit_certs[h]
                    matched_commit = (c_rn, c_val, c_qc)
                else:
                    for (vep, vh, vrn, vval), vmap in list(precommits.items()):
                        if vep == ep and vh == h and vval != "Nil" and roster.is_quorum(set(vmap.keys())):
                            c_qc = QuorumCert(roster.domain, ep, h, vrn, "PRECOMMIT", vval, tuple(vmap.values()))
                            matched_commit = (vrn, vval, c_qc)
                            commit_certs[h] = (ep, vrn, vval, c_qc)
                            break

                if matched_commit is not None:
                    c_rn, c_val, c_qc = matched_commit
                    bcast({"type": "COMMIT_CERT", "payload": c_qc.to_dict()})
                    try:
                        signer.advance_height(c_rn, c_val, c_qc)
                    except WitnessShortfall as exc:
                        # Change 16: the certificate is valid but too few witnesses attested the
                        # advance. This is not a reason to halt: step 3a repeats the request.
                        shortfall(f"h={h} advance", exc)
                    except SignerRejection:
                        metrics["fail_closed_halted"] = True
                        write_status()
                        sys.stdout.write(f"FAIL_CLOSED_HALT {h}\n")
                        sys.stdout.flush()
                        continue
                    else:
                        entered_next_height(h, ep)
                        continue

            # 4. Normal honest step progression at (h, cur_round)
            if (h < target_heights and not metrics["fail_closed_halted"] and is_member and not byzantine_equivocate
                    and signer.pending_attempt() is None):
                now = time.monotonic()
                if step == "PROPOSE":
                    prop = proposals.get((ep, h, cur_round))
                    if prop is not None and estimator is not None and ("P", h, cur_round) not in measured:
                        measured.add(("P", h, cur_round))
                        t_start = signer._step_started.get((h, cur_round, "PROPOSE"))
                        t_got = arrived.get(("P", ep, h, cur_round))
                        if t_start is not None and t_got is not None:
                            measure("PROPOSAL", t_got - t_start)
                    if prop is not None:
                        v_pv: Optional[SignedVote] = None
                        try:
                            v_pv = signer.sign_prevote_value(cur_round, prop)
                        except WitnessShortfall as exc:
                            # Change 16: nothing can be signed until the witnesses answer.
                            shortfall(f"h={h} r={cur_round} PROPOSE", exc)
                        except SignerRejection as exc:
                            metrics["last_reject"] = f"h={h} r={cur_round} PROPOSE: {exc}"
                            try:
                                # Change 9: the lock rule refuses this proposal, so prevote Nil now
                                # and stay in step with the other validators.
                                v_pv = signer.sign_prevote_nil_rejected(cur_round, prop)
                                metrics["nil_on_reject"] = metrics.get("nil_on_reject", 0) + 1
                            except WitnessShortfall as exc2:
                                shortfall(f"h={h} r={cur_round} PROPOSE", exc2, "nil_on_reject")
                            except SignerRejection:
                                v_pv = None      # not a lock refusal: try again next tick
                        if v_pv is not None:
                            sent_votes[(ep, h, cur_round, "PREVOTE")] = v_pv
                            bcast({"type": "VOTE", "payload": v_pv.to_dict()})
                            step = "PREVOTE"
                            signer.start_step_clock(h, cur_round, "PREVOTE")
                    elif now - signer._step_started.get((h, cur_round, "PROPOSE"), now) >= round_timeout(signer.timeout_duration_s, cur_round):
                        try:
                            v_pv = signer.sign_prevote_nil(cur_round, TimeoutEvidence(cur_round, "PROPOSE", now))
                        except WitnessShortfall as exc:
                            # Change 16: too few witnesses answered. Stay in this step.
                            shortfall(f"h={h} r={cur_round} PROPOSE timeout", exc, "timeout")
                        else:
                            sent_votes[(ep, h, cur_round, "PREVOTE")] = v_pv
                            bcast({"type": "VOTE", "payload": v_pv.to_dict()})
                            metrics["timeouts"] += 1
                            step = "PREVOTE"
                            signer.start_step_clock(h, cur_round, "PREVOTE")

                elif step == "PREVOTE":
                    prop = proposals.get((ep, h, cur_round))
                    pv_map = prevotes.get((ep, h, cur_round, prop.value), {}) if prop is not None else {}
                    if prop is not None and roster.is_quorum(set(pv_map.keys())):
                        if estimator is not None and ("V", h, cur_round) not in measured:
                            measured.add(("V", h, cur_round))
                            t_start = signer._step_started.get((h, cur_round, "PREVOTE"))
                            for channel, members, need in (("WARP", roster.warp, roster.qw), ("WEFT", roster.weft, roster.qe)):
                                times = sorted(arrived[("PREVOTE", ep, h, cur_round, prop.value, s_id)]
                                               for s_id in pv_map if s_id in members
                                               and ("PREVOTE", ep, h, cur_round, prop.value, s_id) in arrived)
                                if t_start is not None and len(times) >= need:
                                    measure(channel, times[need - 1] - t_start)
                        qc_pv = QuorumCert(roster.domain, ep, h, cur_round, "PREVOTE", prop.value, tuple(pv_map.values()))
                        try:
                            v_pc = signer.sign_precommit_and_lock(cur_round, prop, qc_pv)
                            sent_votes[(ep, h, cur_round, "PRECOMMIT")] = v_pc
                            # Change 11: the precommit carries the prevote certificate behind the
                            # new lock, so every validator learns of the lock when it is taken.
                            learn_lock_cert(qc_pv)
                            bcast({"type": "VOTE", "payload": v_pc.to_dict(), "lock_cert": qc_pv.to_dict()})
                            step = "PRECOMMIT"
                        except WitnessShortfall as exc:                    # change 16
                            shortfall(f"h={h} r={cur_round} PREVOTE", exc)
                        except SignerRejection as exc:
                            metrics["last_reject"] = f"h={h} r={cur_round} PREVOTE: {exc}"
                    elif now - signer._step_started.get((h, cur_round, "PREVOTE"), now) >= round_timeout(signer.timeout_duration_s, cur_round):
                        try:
                            v_pc = signer.sign_precommit_nil(cur_round, TimeoutEvidence(cur_round, "PREVOTE", now))
                        except WitnessShortfall as exc:
                            # Change 16, as for the Nil prevote above.
                            shortfall(f"h={h} r={cur_round} PREVOTE timeout", exc, "timeout")
                        else:
                            sent_votes[(ep, h, cur_round, "PRECOMMIT")] = v_pc
                            bcast({"type": "VOTE", "payload": v_pc.to_dict()})
                            metrics["timeouts"] += 1
                            cur_round += 1
                            step = "PROPOSE"
                            signer.start_step_clock(h, cur_round, "PROPOSE")

                elif step == "PRECOMMIT":
                    if now - signer._step_started.get((h, cur_round, "PREVOTE"), now) >= 2.0 * round_timeout(signer.timeout_duration_s, cur_round):
                        cur_round += 1
                        step = "PROPOSE"
                        signer.start_step_clock(h, cur_round, "PROPOSE")

            # 5. Periodic rebroadcast of current votes + committed certs (enables catch-up)
            if time.monotonic() - last_rebcast_s >= 0.20:
                last_rebcast_s = time.monotonic()
                write_status()
                for c_h in cert_heights_due(list(commit_certs), rebcast_tick, FULL_CERT_EVERY):
                    bcast({"type": "COMMIT_CERT", "payload": commit_certs[c_h][3].to_dict()})
                rebcast_tick += 1
                if not byzantine_equivocate and (ep, h, cur_round) in sent_props:
                    bcast({"type": "PROPOSAL", "payload": sent_props[(ep, h, cur_round)].to_dict()})
                for kind in ("PREVOTE", "PRECOMMIT"):
                    sv = sent_votes.get((ep, h, cur_round, kind))
                    if sv is not None:
                        bcast({"type": "VOTE", "payload": sv.to_dict()})
    finally:
        write_status()
        transport.close()
        srv.shutdown()
        srv.server_close()
        signer.close()
    return exit_code


# =============================================================================
# 7. CAMPAIGN ORCHESTRATOR (C1..C4)
# =============================================================================

def _ephemeral_port_range() -> Tuple[int, int]:
    """The kernel's range for the source ports of outgoing connections (Linux default if unreadable)."""
    try:
        low, high = (int(x) for x in Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    except (OSError, ValueError):
        low, high = 32768, 60999
    return low, high


_PORTS_HANDED_OUT: Set[int] = set()


def _free_port() -> int:
    """Change 15. A loopback port nothing is bound to, from outside the ephemeral range and not
    handed out before by this process. A port taken with bind(0) lies inside that range: before
    the validator it was meant for could bind it, an outgoing connection of another process
    could be given the same number, and the validator failed with 'Address already in use'."""
    low, high = _ephemeral_port_range()
    pool = [p for p in range(10240, 65536) if not low <= p <= high and p not in _PORTS_HANDED_OUT]
    if not pool:                                   # nothing outside the range: the old way
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])
    for _ in range(400):
        port = pool[int.from_bytes(os.urandom(4), "big") % len(pool)]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        _PORTS_HANDED_OUT.add(port)
        return port
    raise RuntimeError("no free loopback port outside the ephemeral range")


def _percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1))))
    return s[idx]


class TestnetRig:
    def __init__(self, root: Path, all_vids: Tuple[str, ...], anchored: bool = False) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.wit_ids = ("wit1", "wit2", "wit3", "wit4")
        self.all_vids = all_vids
        self.pki = MeshPKI(root / "pki", self.wit_ids, all_vids)
        self.wit_kr = Ed25519Keyring(self.wit_ids, domain_seed="woven-p5-wit-ed25519")
        self.wit_ports = {w: _free_port() for w in self.wit_ids}
        self.val_ports = {v: _free_port() for v in all_vids}
        self.wit_procs: Dict[str, subprocess.Popen] = {}
        self.val_procs: Dict[str, subprocess.Popen] = {}
        # Change 36: anchored witnesses. Anchors live in a directory of their own, which the tests'
        # restores and wipes of witness databases never touch (the trust assumption).
        self.anchored = anchored
        self.wit_seeds: Dict[str, bytes] = dict(self.wit_kr._seeds)
        self.wit_pubs: Dict[str, str] = {w: self.wit_kr.pub_hex(w) for w in self.wit_ids}
        self.wit_gens: Dict[str, int] = {w: 0 for w in self.wit_ids}
        self.eps: List[Dict[str, Any]] = []

    def witness_seed(self, w: str) -> bytes:
        return self.wit_seeds[w]

    def anchor_path(self, w: str) -> Path:
        return self.root / "anchors" / f"{w}.anchor"

    def _write_witness_cfg(self, w: str) -> Path:
        key, crt, _ = self.pki.witness_certs[w]
        cfg: Dict[str, Any] = {
            "witness_id": w, "port": self.wit_ports[w], "db_path": str(self.root / f"{w}.db"),
            "seed_hex": self.wit_seeds[w].hex(), "ca_crt": str(self.pki.ca_crt),
            "srv_crt": str(crt), "srv_key": str(key),
            "pin_to_key": {self.pki.validator_certs[v][2]: v for v in self.all_vids},
        }
        if self.anchored:
            cfg.update({"anchor_path": str(self.anchor_path(w)), "anchor_generation": self.wit_gens[w],
                        "peers_path": str(self.root / "witness_peers.json")})
        cfg_p = self.root / f"cfg_{w}.json"
        cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
        return cfg_p

    def _write_peers(self) -> None:
        peers = {w: {"pub": self.wit_pubs[w], "g": self.wit_gens[w]} for w in self.wit_ids}
        (self.root / "witness_peers.json").write_text(json.dumps(peers), encoding="utf-8")

    def _endpoint(self, w: str) -> Dict[str, Any]:
        ep: Dict[str, Any] = {"witness_id": w, "host": "127.0.0.1", "port": self.wit_ports[w],
                              "ed25519_pub_hex": self.wit_pubs[w], "tls_cert_sha256": self.pki.witness_certs[w][2]}
        if self.anchored:
            ep["anchor_generation"] = self.wit_gens[w]
        return ep

    def _wait_for_witnesses(self, eps: List[Dict[str, Any]], only: Optional[Set[str]] = None) -> None:
        # Wait for pinned mTLS PING from validator 0
        v0 = self.all_vids[0]
        v0_key, v0_crt, _ = self.pki.validator_certs[v0]
        cli = PinnedMTLSWitnessClient(
            tuple(WitnessEndpoint(**e) for e in eps), self.pki.ca_crt, v0_crt, v0_key, production_mode=False
        )
        for ep in cli.endpoints:
            if only is not None and ep.witness_id not in only:
                continue
            t0 = time.monotonic()
            while time.monotonic() - t0 < 5.0:
                if cli.rpc_one(ep, {"op": "PING"}, verify_sig=False) is not None:
                    break
                time.sleep(0.03)
            else:
                raise RuntimeError(f"Witness {ep.witness_id} failed to start")

    def start_witnesses(self) -> List[Dict[str, Any]]:
        if self.anchored:
            self._write_peers()
        for w in self.wit_ids:
            if self.anchored and not self.anchor_path(w).exists():
                WitnessAnchor.create(self.anchor_path(w), w, self.wit_gens[w])     # enrolled: a fresh anchor
            cfg_p = self._write_witness_cfg(w)
            self.wit_procs[w] = subprocess.Popen([sys.executable, __file__, "--witness", str(cfg_p)])
        self.eps = [self._endpoint(w) for w in self.wit_ids]
        self._wait_for_witnesses(self.eps)
        return [dict(e) for e in self.eps]

    def reenroll_witness(self, w: str, wait_quiet: bool = True) -> List[Dict[str, Any]]:
        """Change 36. Controlled re-enrollment of a witness whose anchor is lost (the machine is
        replaced): its database and anchor are gone; it comes back under the next generation with a
        new signing key and a new anchor that must seed every key of the set before answering for
        it. The witness peers file and the endpoints the signers pin are updated (a roster act:
        signers must be given the returned endpoints). The TLS certificate is kept here. With
        wait_quiet, returns once the witness's quiet period (ANCHOR_REENROLL_QUIET_S) is over:
        change 37 times it from the witness process's start, which is before it first answers."""
        if not self.anchored:
            raise RuntimeError("re-enrollment is for anchored witnesses")
        p = self.wit_procs.pop(w, None)
        if p is not None and p.poll() is None:
            p.terminate()
            p.wait(timeout=5)
        for f in (self.root / f"{w}.db", self.anchor_path(w)):
            if f.exists():
                f.unlink()
        g = self.wit_gens[w] + 1
        self.wit_gens[w] = g
        self.wit_seeds[w] = hashlib.sha256(f"woven-p5-wit-ed25519-reenrolled:{w}:{g}".encode()).digest()
        s = self.wit_seeds[w]
        self.wit_pubs[w] = (_LIBCRYPTO.public_key(s) if _LIBCRYPTO is not None else ed25519_public_key(s)).hex()
        WitnessAnchor.create(self.anchor_path(w), w, g, origin="reenrolled", seed_required=tuple(self.all_vids))
        self._write_peers()
        self.wit_procs[w] = subprocess.Popen([sys.executable, __file__, "--witness", str(self._write_witness_cfg(w))])
        self.eps = [self._endpoint(x) for x in self.wit_ids]
        self._wait_for_witnesses(self.eps, only={w})
        if wait_quiet:
            time.sleep(ANCHOR_REENROLL_QUIET_S + 0.1)    # change 37: its quiet period began before it answered
        return [dict(e) for e in self.eps]

    def start_validator(
        self, vid: str, wit_eps: List[Dict[str, Any]], pinned_rosters: Dict[int, Roster],
        height_values: Dict[int, str], target_heights: int, byz: bool = False, timeout_s: float = 0.30,
        extra_cfg: Optional[Dict[str, Any]] = None,
    ) -> subprocess.Popen:
        key, crt, _ = self.pki.validator_certs[vid]
        peers = {
            v: {"host": "127.0.0.1", "port": self.val_ports[v], "pin": self.pki.validator_certs[v][2]}
            for v in self.all_vids
        }
        cfg = {
            "validator_id": vid, "all_validators": list(self.all_vids),
            "genesis_epoch": 1,
            "pinned_rosters": {str(k): r.to_dict() for k, r in pinned_rosters.items()},
            "height_values": {str(k): v for k, v in height_values.items()},
            "target_heights": target_heights, "byzantine_equivocate": byz, "timeout_s": timeout_s * TIME_SCALE,
            "max_runtime_s": 25.0 * TIME_SCALE,
            "witness_endpoints": wit_eps, "ca_crt": str(self.pki.ca_crt),
            "node_crt": str(crt), "node_key": str(key),
            "my_port": self.val_ports[vid], "peers": peers,
            "db_path": str(self.root / f"val_{vid}.db"),
            "status_path": str(self.root / f"status_{vid}.json"),
        }
        if extra_cfg:
            cfg.update(extra_cfg)                    # change 29: harness options (adaptive_timeout, net_delay, max_runtime_s)
        cfg_p = self.root / f"cfg_val_{vid}.json"
        cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
        p = subprocess.Popen(
            [sys.executable, __file__, "--validator", str(cfg_p)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.val_procs[vid] = p
        return p

    def read_status(self, vid: str) -> Optional[Dict[str, Any]]:
        p = self.root / f"status_{vid}.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return None

    def stop_all(self) -> None:
        for d in (self.val_procs, self.wit_procs):
            for k, p in list(d.items()):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                d.pop(k, None)


def _usable_cpus() -> int:
    if hasattr(os, "sched_getaffinity"):
        return max(1, len(os.sched_getaffinity(0)))
    return max(1, os.cpu_count() or 1)


def _time_scale() -> float:
    """Harness deadline multiplier: deadlines were sized for 4 CPUs."""
    env = os.environ.get("WOVEN_P5_TIME_SCALE")
    if env:
        return max(1.0, float(env))
    return max(1.0, 4.0 / _usable_cpus())


TIME_SCALE = _time_scale()


def _progress(rig: "TestnetRig", vids: Tuple[str, ...]) -> str:
    """One-line per-node state, appended to campaign assertion messages."""
    parts = []
    for v in vids:
        st = rig.read_status(v) or {}
        mt = st.get("metrics", {})
        parts.append(
            f"{v}:h={st.get('height')} r={st.get('round')} to={mt.get('timeouts')} "
            f"skip={mt.get('round_skips')} q={st.get('quarantined')} rej={mt.get('last_reject')!r}"
        )
    return f"[cpus={_usable_cpus()} scale={TIME_SCALE}] " + "; ".join(parts)


def _wait_for_condition(fn: Any, timeout_s: float = 20.0) -> bool:
    t0 = time.monotonic()
    timeout_s *= TIME_SCALE
    while time.monotonic() - t0 < timeout_s:
        if fn():
            return True
        time.sleep(0.05)
    return False


def _assert_nothing_dropped(statuses: Dict[str, Any]) -> None:
    """Change 12 drops and counts a peer message that raises while it is handled. No campaign
    sends such a message, so a count here means a well-formed message was mishandled."""
    dropped = {v: (st or {}).get("metrics", {}).get("malformed_msgs", 0) for v, st in statuses.items()}
    assert not any(dropped.values()), f"validators dropped well-formed messages: {dropped}"


def run_all_campaigns() -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # --- C1: Clean Multi-Height (h=0..3) + Certified Dynamic Roster Handoff (Epoch 1 -> Epoch 2) ---
        vids_c1 = ("w1", "w2", "w3", "w4", "w5", "e1", "e2", "e3", "e4", "e5")
        r_e1 = Roster("woven.p5", 1, ("w1", "w2", "w3", "w4"), ("e1", "e2", "e3", "e4"))
        r_e2 = Roster("woven.p5", 2, ("w1", "w2", "w3", "w5"), ("e1", "e2", "e3", "e5"))
        rig1 = TestnetRig(root / "c1", vids_c1)
        try:
            wit_eps = rig1.start_witnesses()
            h_vals = {0: "blk_h0_e1", 1: "blk_h1_rot|next_epoch=2", 2: "blk_h2_e2", 3: "blk_h3_e2"}
            for v in vids_c1:
                rig1.start_validator(v, wit_eps, {1: r_e1, 2: r_e2}, h_vals, target_heights=4)
            ok = _wait_for_condition(
                lambda: all((st := rig1.read_status(v)) is not None and st["height"] == 4 for v in vids_c1),
                timeout_s=22.0,
            )
            assert ok, "C1 timed out waiting for all 10 validators to reach height 4 " + _progress(rig1, vids_c1)
            statuses = {v: rig1.read_status(v) for v in vids_c1}
            _assert_nothing_dropped(statuses)
            # Verify zero conflicting commits across all 10 nodes & Epoch 2 roster rotation
            lats: List[float] = []
            for h in range(4):
                vals = {(statuses[v]["commits"][str(h)]["epoch"], statuses[v]["commits"][str(h)]["value"]) for v in vids_c1}
                assert len(vals) == 1, f"Conflicting commit at height {h}: {vals}"
            # Verify Epoch 2 QCs contain only Epoch 2 members (zero retired w4/e4 votes)
            for h in (2, 3):
                signers = set(statuses["w1"]["commits"][str(h)]["signers"])
                assert "w4" not in signers and "e4" not in signers
                assert signers.issubset(set(r_e2.all_validators))
            # Newcomers sign in epoch 2 and retired members never do, read from each node's
            # durable signed_slots (commit QCs hold whichever quorum arrived first, and the
            # six incumbents alone are an epoch-2 quorum).
            epoch2_signed = {v: statuses[v].get("signed_by_epoch", {}).get("2", 0) for v in vids_c1}
            assert epoch2_signed["w5"] >= 1 and epoch2_signed["e5"] >= 1, f"newcomers idle in epoch 2: {epoch2_signed}"
            assert epoch2_signed["w4"] == 0 and epoch2_signed["e4"] == 0, f"retired members signed in epoch 2: {epoch2_signed}"
            for v in vids_c1:
                lats.extend(statuses[v]["metrics"]["commit_latencies_ms"])
            out["C1_CLEAN_AND_EPOCH_ROTATION"] = {
                "pass": True, "heights_finalized": 4, "conflicting_commits": 0,
                "epoch_transition": "1 -> 2 at h=2",
                "h2_signers": statuses["w1"]["commits"]["2"]["signers"],
                "epoch2_votes_signed": epoch2_signed,
                "latency_ms": {"p50": _percentile(lats, 50), "p95": _percentile(lats, 95), "p99": _percentile(lats, 99)},
            }
        finally:
            rig1.stop_all()

        # --- C2: Fail-Closed Halt on Unpinned Successor Epoch (Epoch 99) ---
        vids_c2 = ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")
        rig2 = TestnetRig(root / "c2", vids_c2)
        try:
            wit_eps = rig2.start_witnesses()
            h_vals = {0: "blk_h0_bad|next_epoch=99", 1: "blk_h1_unreachable"}
            for v in vids_c2:
                rig2.start_validator(v, wit_eps, {1: r_e1}, h_vals, target_heights=2)
            ok = _wait_for_condition(
                lambda: all((st := rig2.read_status(v)) is not None and st["metrics"]["fail_closed_halted"] for v in vids_c2),
                timeout_s=15.0,
            )
            assert ok, "C2 did not fail-closed halt all honest validators " + _progress(rig2, vids_c2)
            for v in vids_c2:
                st = rig2.read_status(v)
                assert st["height"] == 0 and st["epoch"] == 1
            out["C2_FAIL_CLOSED_UNPINNED_EPOCH"] = {"pass": True, "halted_validators": 8, "height_stayed": 0}
        finally:
            rig2.stop_all()

        # --- C3: Active Byzantine Equivocation (w4 + e4 = exact 1W+1E in-bound) across h=0..3 ---
        rig3 = TestnetRig(root / "c3", vids_c2)
        honest_c3 = ("w1", "w2", "w3", "e1", "e2", "e3")
        try:
            wit_eps = rig3.start_witnesses()
            h_vals = {0: "blk_h0_byz", 1: "blk_h1_byz", 2: "blk_h2_byz", 3: "blk_h3_byz"}
            for v in vids_c2:
                rig3.start_validator(v, wit_eps, {1: r_e1}, h_vals, target_heights=4, byz=(v in ("w4", "e4")), timeout_s=0.25)
            ok = _wait_for_condition(
                lambda: all((st := rig3.read_status(v)) is not None and st["height"] == 4 for v in honest_c3),
                timeout_s=22.0,
            )
            assert ok, "C3 honest validators failed to finalize h=0..3 under 1W+1E Byzantine equivocation " + _progress(rig3, honest_c3)
            statuses = {v: rig3.read_status(v) for v in honest_c3}
            _assert_nothing_dropped(statuses)
            for h in range(4):
                vals = {statuses[v]["commits"][str(h)]["value"] for v in honest_c3}
                assert vals == {h_vals[h]}, f"Unexpected/conflicting value at h={h}: {vals}"
            out["C3_BYZANTINE_EQUIVOCATION_1W1E"] = {
                "pass": True, "heights_finalized": 4, "conflicting_commits": 0,
                "byzantine_nodes": ["w4", "e4"],
                "honest_timeouts": sum(statuses[v]["metrics"]["timeouts"] for v in honest_c3),
            }
        finally:
            rig3.stop_all()

        # --- C4: Mid-Height OS SIGKILL (-9) + Timeout Round Change + Certified Catch-Up & Rejoin ---
        rig4 = TestnetRig(root / "c4", vids_c2)
        others_c4 = ("w1", "w2", "w4", "e1", "e2", "e3", "e4")
        try:
            wit_eps = rig4.start_witnesses()
            h_vals = {0: "blk_h0_c4", 1: "blk_h1_c4", 2: "blk_h2_c4", 3: "blk_h3_c4"}
            for v in vids_c2:
                rig4.start_validator(v, wit_eps, {1: r_e1}, h_vals, target_heights=4, timeout_s=0.25)
            # Wait for w3 to commit height 0 cleanly, then send real OS SIGKILL (-9)
            w3_proc = rig4.val_procs["w3"]
            line = w3_proc.stdout.readline().strip()
            assert line == "HEIGHT_COMMITTED 0", f"Unexpected w3 stdout: {line}"
            os.kill(w3_proc.pid, signal.SIGKILL)
            kill_rc = w3_proc.wait(timeout=3.0)
            assert kill_rc == -signal.SIGKILL
            rig4.val_procs.pop("w3", None)

            # Wait for surviving 7 nodes to commit heights 1 and 2 (height 2 proposer is dead w3 -> timeout round change!)
            ok_mid = _wait_for_condition(
                lambda: all((st := rig4.read_status(v)) is not None and st["height"] >= 3 for v in others_c4),
                timeout_s=20.0,
            )
            assert ok_mid, "C4 surviving 7 validators failed to advance past dead w3 " + _progress(rig4, others_c4)
            # Restart w3 as fresh OS process -> must pass mTLS witness continuity, catch up h=1,2, commit h=3
            rig4.start_validator("w3", wit_eps, {1: r_e1}, h_vals, target_heights=4, timeout_s=0.25)
            ok_end = _wait_for_condition(
                lambda: all((st := rig4.read_status(v)) is not None and st["height"] == 4 for v in vids_c2),
                timeout_s=20.0,
            )
            assert ok_end, "C4 restarted w3 failed to catch up and commit height 3 " + _progress(rig4, vids_c2)
            st_w1 = rig4.read_status("w1")
            st_w3 = rig4.read_status("w3")
            _assert_nothing_dropped({v: rig4.read_status(v) for v in vids_c2})
            assert not st_w3["quarantined"]
            for h in range(4):
                assert st_w3["commits"][str(h)]["value"] == st_w1["commits"][str(h)]["value"] == h_vals[h]
            out["C4_SIGKILL_CATCHUP_REJOIN"] = {
                "pass": True, "kill_rc": kill_rc, "h2_round": st_w1["commits"]["2"]["round"],
                "w3_final_height": st_w3["height"], "conflicting_commits": 0,
            }
        finally:
            rig4.stop_all()

    out["SCOPE_BOUNDARY"] = {
        "pass": True,
        "note": "127.0.0.1 loopback multi-process integration (production_mode=False). Physical host separation (G2), WAN tc netem profiles, and paired CometBFT benchmarks remain OPEN.",
    }
    return out


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--witness":
        run_witness_daemon(sys.argv[2])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "--validator":
        return run_validator_node(sys.argv[2])

    results = run_all_campaigns()
    out_path = Path("woven_p5_multiheight_testnet_results.json")
    raw = (json.dumps({
        "suite": "WOVEN_P5_MULTIHEIGHT_MTLS_TESTNET_LOOPBACK",
        "disposition": "RESEARCH_GO_PRODUCTION_NO_GO",
        "gates_status": {"P2": "OPEN", "P3": "OPEN", "P4": "OPEN", "P5": "OPEN", "P6_P7": "OPEN", "G2": "OPEN"},
        "harness": {"usable_cpus": _usable_cpus(), "time_scale": TIME_SCALE, "ed25519_backend": ED25519_BACKEND},
        "results": results,
    }, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    for k, v in results.items():
        print(f"  [{'PASS' if v['pass'] else 'FAIL'}] {k}: {v}")
    print(f"\nArtifact written: {out_path}  SHA-256: {digest}")
    return 0 if all(v["pass"] for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
