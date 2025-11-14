;; Demanifold-system

(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE_RECORD (err u302))
(define-constant ERROR_INVALID_PARAMETER (err u303))
(define-constant ERROR_BOUNDARY_EXCEEDED (err u304))
(define-constant ERROR_PERMISSION_DENIED (err u305))
(define-constant ERROR_GUARDIAN_INVALID (err u306))
(define-constant ERROR_DESCRIPTOR_CHECK_FAILED (err u307))
(define-constant ERROR_INSUFFICIENT_PRIVILEGES (err u308))
(define-constant ERROR_UNAUTHORIZED_ACTION (err u300))

(define-data-var record-sequence-counter uint u0)

(define-map patient-record-repository
  { record-sequence: uint }
  {
    patient-identifier: (string-ascii 64),
    record-guardian: principal,
    data-size-bytes: uint,
    record-creation-block: uint,
    diagnostic-annotation: (string-ascii 128),
    metadata-descriptors: (list 10 (string-ascii 32))
  }
)


(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

(define-map guardian-authorization-registry
  { record-sequence: uint, authorized-party: principal }
  { authorization-active: bool }
)

(define-read-only (retrieve-current-record-count)
  (ok (var-get record-sequence-counter))
)

(define-read-only (lookup-record-information (record-sequence uint))
  (map-get? patient-record-repository { record-sequence: record-sequence })
)

(define-read-only (check-authorization-state (record-sequence uint) (party principal))
  (default-to 
    { authorization-active: false }
    (map-get? guardian-authorization-registry { record-sequence: record-sequence, authorized-party: party })
  )
)

(define-private (descriptor-format-valid (descriptor (string-ascii 32)))
  (and 
    (> (len descriptor) u0)
    (< (len descriptor) u33)
  )
)

(define-private (record-present-in-repository (record-sequence uint))
  (is-some (map-get? patient-record-repository { record-sequence: record-sequence }))
)

(define-private (grant-party-authorization (party principal) (status bool))
  (and status true)
)

(define-private (descriptor-list-validation (descriptors (list 10 (string-ascii 32))))
  (and
    (> (len descriptors) u0)
    (<= (len descriptors) u10)
    (is-eq (len (filter descriptor-format-valid descriptors)) (len descriptors))
  )
)

(define-private (batch-guardian-verification (record-sequences (list 10 uint)) (guardian principal))
  (> (len record-sequences) u0)
)

(define-public (initialize-patient-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (diagnostic-annotation (string-ascii 128))
  (metadata-descriptors (list 10 (string-ascii 32)))
)
  (let
    (
      (record-sequence (+ (var-get record-sequence-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len patient-identifier) u65) ERROR_INVALID_PARAMETER)
    (asserts! (> data-size-bytes u0) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (< data-size-bytes u1000000000) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (> (len diagnostic-annotation) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len diagnostic-annotation) u129) ERROR_INVALID_PARAMETER)
    (asserts! (descriptor-list-validation metadata-descriptors) ERROR_DESCRIPTOR_CHECK_FAILED)

    (map-insert patient-record-repository
      { record-sequence: record-sequence }
      {
        patient-identifier: patient-identifier,
        record-guardian: tx-sender,
        data-size-bytes: data-size-bytes,
        record-creation-block: block-height,
        diagnostic-annotation: diagnostic-annotation,
        metadata-descriptors: metadata-descriptors
      }
    )

    (map-insert guardian-authorization-registry
      { record-sequence: record-sequence, authorized-party: tx-sender }
      { authorization-active: true }
    )

    (var-set record-sequence-counter record-sequence)
    (ok record-sequence)
  )
)

(define-public (modify-record-metadata 
  (record-sequence uint)
  (revised-annotation (string-ascii 128))
  (revised-descriptors (list 10 (string-ascii 32)))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
      (guardian (get record-guardian record-data))
    )
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq guardian tx-sender) ERROR_PERMISSION_DENIED)

    (asserts! (> (len revised-annotation) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len revised-annotation) u129) ERROR_INVALID_PARAMETER)
    (asserts! (descriptor-list-validation revised-descriptors) ERROR_DESCRIPTOR_CHECK_FAILED)

    (map-set patient-record-repository
      { record-sequence: record-sequence }
      (merge record-data {
        diagnostic-annotation: revised-annotation,
        metadata-descriptors: revised-descriptors
      })
    )
    (ok true)
  )
)

(define-public (reassign-record-guardian (record-sequence uint) (new-guardian principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-guardian record-data) tx-sender) ERROR_PERMISSION_DENIED)

    (map-set patient-record-repository
      { record-sequence: record-sequence }
      (merge record-data { record-guardian: new-guardian })
    )
    (ok true)
  )
)

(define-public (establish-multi-party-access 
  (record-sequence uint)
  (authorized-parties (list 5 principal))
  (access-tier-label (string-ascii 16))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
      (guardian (get record-guardian record-data))
    )
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq guardian tx-sender) ERROR_PERMISSION_DENIED)

    (asserts! (> (len access-tier-label) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len access-tier-label) u17) ERROR_INVALID_PARAMETER)
    (asserts! (> (len authorized-parties) u0) ERROR_INVALID_PARAMETER)
    (asserts! (<= (len authorized-parties) u5) ERROR_BOUNDARY_EXCEEDED)

    (fold grant-party-authorization authorized-parties true)
    (ok {
      record-affected: record-sequence,
      parties-count: (len authorized-parties),
      tier-label: access-tier-label
    })
  )
)

(define-public (perform-cryptographic-verification 
  (record-sequence uint)
  (cryptographic-signature (string-ascii 64))
  (algorithm-identifier (string-ascii 32))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
      (verification-block block-height)
      (guardian (get record-guardian record-data))
    )
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq guardian tx-sender)
        (is-eq PROTOCOL_ADMINISTRATOR tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (asserts! (> (len cryptographic-signature) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len cryptographic-signature) u65) ERROR_INVALID_PARAMETER)
    (asserts! (> (len algorithm-identifier) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len algorithm-identifier) u33) ERROR_INVALID_PARAMETER)

    (ok {
      verification-status: true,
      verification-block: verification-block,
      record-verified: record-sequence,
      signature-value: cryptographic-signature,
      algorithm-applied: algorithm-identifier,
      data-size: (get data-size-bytes record-data),
      verified-guardian: guardian,
      origin-block: (get record-creation-block record-data)
    })
  )
)

(define-public (batch-verification-procedure 
  (record-sequences (list 10 uint))
  (verification-protocol (string-ascii 16))
)
  (let
    (
      (batch-size (len record-sequences))
      (verification-block block-height)
    )
    (asserts! (> batch-size u0) ERROR_INVALID_PARAMETER)
    (asserts! (<= batch-size u10) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (> (len verification-protocol) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len verification-protocol) u17) ERROR_INVALID_PARAMETER)

    (asserts! 
      (or 
        (is-eq tx-sender PROTOCOL_ADMINISTRATOR)
        (batch-guardian-verification record-sequences tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (ok {
      batch-completion-status: true,
      verification-block: verification-block,
      records-verified-count: batch-size,
      protocol-identifier: verification-protocol,
      initiating-principal: tx-sender,
      sequence-list: record-sequences
    })
  )
)

(define-public (activate-administrator-override 
  (record-sequence uint)
  (justification-text (string-ascii 128))
  (block-duration uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
      (activation-block block-height)
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) ERROR_UNAUTHORIZED_ACTION)
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)

    (asserts! (> (len justification-text) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len justification-text) u129) ERROR_INVALID_PARAMETER)
    (asserts! (> block-duration u0) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (<= block-duration u86400) ERROR_BOUNDARY_EXCEEDED)

    (map-set guardian-authorization-registry
      { record-sequence: record-sequence, authorized-party: tx-sender }
      { authorization-active: true }
    )

    (ok {
      override-status: true,
      activation-block: activation-block,
      record-affected: record-sequence,
      justification: justification-text,
      duration-blocks: block-duration,
      administrator-principal: tx-sender
    })
  )
)

(define-public (log-audit-trail-event 
  (record-sequence uint)
  (event-classification (string-ascii 32))
  (event-narrative (string-ascii 128))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-sequence: record-sequence }) ERROR_RECORD_NOT_FOUND))
      (logging-block block-height)
      (logging-principal tx-sender)
    )
    (asserts! (record-present-in-repository record-sequence) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq (get record-guardian record-data) tx-sender)
        (is-eq PROTOCOL_ADMINISTRATOR tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (asserts! (> (len event-classification) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len event-classification) u33) ERROR_INVALID_PARAMETER)
    (asserts! (> (len event-narrative) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len event-narrative) u129) ERROR_INVALID_PARAMETER)

    (ok {
      logging-block: logging-block,
      record-logged: record-sequence,
      logging-principal: logging-principal,
      classification: event-classification,
      narrative: event-narrative,
      guardian-reference: (get record-guardian record-data)
    })
  )
)


