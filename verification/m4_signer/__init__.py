"""M4 research model of the effect-mediated validator signer (research only; Production NO-GO).

Modules:
- abstract_core: one honest validator's local state and honest actions of
  formal/formal_p2_corrected/WovenP2_Core.tla, transcribed (UNLOCK_ENABLED = TRUE,
  UNSAFE_UNLOCK = FALSE, CRASH_ENABLED = TRUE).
- effect_signer: the concrete signer, a state machine over nine effects, with planted mutations.
- receipts: symbolic receipt sets for the search, and the domain-bound receipt preimage signed with
  real Ed25519 (the strict Python reference).
- search: the exhaustive search and its monitor (refinement and signer checks).
- provisioning: the per-(deployment, witness, validator, generation, policy) key inventory check.

Checks raise exceptions or record violations; nothing here uses assert, so python3 -O gives the
same results.
"""
