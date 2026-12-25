# Cloud identity handoff · synthetic evidence

## 2027-01-04 02:18 UTC · revision 1 · initial

- Account at issuance is **unresolved** (missing_issuance).
- 28 GetObject requests, 24 distinct successful keys, 4 denied and 0 unknown.
- Credential alias K7 appears on 28 requests.
- Successful requests: C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23, C24
- Denied: C25, C26, C27, C28
- Shared sign-in address: E1, E2
- Bucket policy: allow_in_snapshot B1
- Policy history is partial. Effective permissions remain unknown.
- Obtain unique STS issuance and session evidence for the observed requests.

## 2027-01-04 02:23 UTC · revision 2 · supported

- Account at issuance is **Ben** (historical_binding).
- 28 GetObject requests, 24 distinct successful keys, 4 denied and 0 unknown.
- Credential alias K7 appears on 28 requests.
- Successful requests: C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23, C24
- Denied: C25, C26, C27, C28
- Shared sign-in address: E1, E2
- T1 links 28 requests to a session issued at 2027-01-04T02:12:00+00:00 for subject L/S2. Historical bindings include M1 (Ben).
- Role trust: allow_in_snapshot R1
- Bucket policy: allow_in_snapshot B1
- Policy history is partial. Effective permissions remain unknown.
- Check device-bound request evidence separately. Verify delivery independently.

## 2027-01-04 02:31 UTC · revision 3 · withdrawn

- Account at issuance is **conflicted** (conflicting_history).
- 28 GetObject requests, 24 distinct successful keys, 4 denied and 0 unknown.
- Credential alias K7 appears on 28 requests.
- Successful requests: C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23, C24
- Denied: C25, C26, C27, C28
- Shared sign-in address: E1, E2
- T1 links 28 requests to a session issued at 2027-01-04T02:12:00+00:00 for subject L/S2. Historical bindings include M1 (Ben), M2 (Asha).
- Role trust: allow_in_snapshot R1
- Bucket policy: allow_in_snapshot B1
- Policy history is partial. Effective permissions remain unknown.
- Withdraw account attribution. Reconcile both records with the issuer at issuance.

## 2027-01-04 02:35 UTC · revision 4 · restored

- Account at issuance is **Ben** (issuer_resolution).
- 28 GetObject requests, 24 distinct successful keys, 4 denied and 0 unknown.
- Credential alias K7 appears on 28 requests.
- Successful requests: C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16, C17, C18, C19, C20, C21, C22, C23, C24
- Denied: C25, C26, C27, C28
- Shared sign-in address: E1, E2
- T1 links 28 requests to a session issued at 2027-01-04T02:12:00+00:00 for subject L/S2. Historical bindings include M1 (Ben), M2 (Asha).
- Issuer audit A1 confirms M1 and explicitly supersedes M2 at issuance.
- Role trust: allow_in_snapshot R1
- Bucket policy: allow_in_snapshot B1
- Policy history is partial. Effective permissions remain unknown.
- Check device-bound request evidence separately. Verify delivery independently.

- The operator, exact sign-in, endpoint and completed delivery remain unknown.
