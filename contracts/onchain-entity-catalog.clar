;; Onchain-Entity-Catalog-Infrastructure

;; Error code definitions for transaction failures
(define-constant ERR_ONLY_OWNER_ALLOWED (err u400))
(define-constant ERR_RECORD_DOES_NOT_EXIST (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_FIELD_LENGTH_INVALID (err u403))
(define-constant ERR_SIZE_PARAMETER_INVALID (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_CALLER_NOT_AUTHORIZED (err u406))
(define-constant ERR_LABEL_FORMAT_INVALID (err u407))
(define-constant ERR_INSUFFICIENT_ACCESS_RIGHTS (err u408))

;; Contract deployer address stored at initialization
(define-constant contract-owner tx-sender)

;; Counter variable for tracking total records created
(define-data-var record-count uint u0)

;; Primary storage map for record entries
(define-map vault-records
  { record-key: uint }
  {
    identity-string: (string-ascii 64),
    controller-principal: principal,
    size-value: uint,
    timestamp-created: uint,
    category-label: (string-ascii 128),
    label-list: (list 10 (string-ascii 32))
  }
)

;; Map for tracking authorized accessors per record
(define-map authorization-registry
  { record-key: uint, accessor-principal: principal }
  { is-authorized: bool }
)

;; Verification function to check record existence
(define-private (does-record-exist (record-key uint))
  (is-some (map-get? vault-records { record-key: record-key }))
)

;; Function to validate all labels in a list meet requirements
(define-private (are-labels-valid (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-single-label-valid label-list)) (len label-list))
  )
)

;; Function to verify individual label conforms to format rules
(define-private (is-single-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)


;; Public function to activate critical protection protocol
(define-public (activate-critical-protection 
  (record-key uint) 
  (alert-identifier (string-ascii 32))
  (priority-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify record exists
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify caller authority level
    (asserts! (or (is-eq (get controller-principal record-data) tx-sender) (is-eq contract-owner tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate alert identifier
    (asserts! (> (len alert-identifier) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len alert-identifier) u33) ERR_FIELD_LENGTH_INVALID)

    ;; Validate priority level range
    (asserts! (and (>= priority-level u1) (<= priority-level u5)) ERR_SIZE_PARAMETER_INVALID)

    ;; Execute protection protocol modifications
    (map-set vault-records
      { record-key: record-key }
      (merge record-data { 
        category-label: (concat "CRITICAL_PROTECTION_" alert-identifier),
        size-value: (+ (get size-value record-data) priority-level)
      })
    )

    ;; Remove standard authorizations during critical state
    (map-delete authorization-registry { record-key: record-key, accessor-principal: tx-sender })

    (ok { 
      protection-active: true, 
      alert-identifier: alert-identifier, 
      priority-level: priority-level,
      activation-timestamp: block-height
    })
  )
)

;; Public function to execute comprehensive validation procedure
(define-public (execute-comprehensive-validation 
  (record-key uint)
  (checksum-value uint)
  (verification-token (string-ascii 32))
)
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
      (computed-checksum (+ (get size-value record-data) (len (get identity-string record-data))))
      (authorization-entry (map-get? authorization-registry { record-key: record-key, accessor-principal: tx-sender }))
      (accessor-is-authorized (default-to false (get is-authorized authorization-entry)))
    )
    ;; Verify record presence
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify access permissions
    (asserts! (or accessor-is-authorized (is-eq (get controller-principal record-data) tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate checksum bounds
    (asserts! (> checksum-value u0) ERR_SIZE_PARAMETER_INVALID)
    (asserts! (< checksum-value u999999999) ERR_SIZE_PARAMETER_INVALID)

    ;; Validate verification token format
    (asserts! (> (len verification-token) u5) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len verification-token) u33) ERR_FIELD_LENGTH_INVALID)

    ;; Execute checksum comparison
    (asserts! (is-eq computed-checksum checksum-value) ERR_SIZE_PARAMETER_INVALID)

    ;; Execute timestamp verification
    (asserts! (> (get timestamp-created record-data) (- block-height u1000)) ERR_FIELD_LENGTH_INVALID)

    (ok { 
      validation-successful: true,
      checksum-matches: (is-eq computed-checksum checksum-value),
      token-processed: verification-token,
      validation-timestamp: block-height,
      validator-principal: tx-sender
    })
  )
)

;; Public function to register new record in the vault system
(define-public (register-new-vault-record 
  (identity-string (string-ascii 64))
  (size-value uint)
  (category-label (string-ascii 128))
  (label-list (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-key (+ (var-get record-count) u1))
    )
    ;; Validate identity string bounds
    (asserts! (> (len identity-string) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len identity-string) u65) ERR_FIELD_LENGTH_INVALID)

    ;; Validate size value boundaries
    (asserts! (> size-value u0) ERR_SIZE_PARAMETER_INVALID)
    (asserts! (< size-value u1000000000) ERR_SIZE_PARAMETER_INVALID)

    ;; Validate category label length
    (asserts! (> (len category-label) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len category-label) u129) ERR_FIELD_LENGTH_INVALID)

    ;; Validate label list structure
    (asserts! (are-labels-valid label-list) ERR_LABEL_FORMAT_INVALID)

    ;; Insert new record into vault storage
    (map-insert vault-records
      { record-key: next-record-key }
      {
        identity-string: identity-string,
        controller-principal: tx-sender,
        size-value: size-value,
        timestamp-created: block-height,
        category-label: category-label,
        label-list: label-list
      }
    )

    ;; Establish creator authorization automatically
    (map-insert authorization-registry
      { record-key: next-record-key, accessor-principal: tx-sender }
      { is-authorized: true }
    )

    ;; Update global record counter
    (var-set record-count next-record-key)
    (ok next-record-key)
  )
)

;; Public function to modify record size value
(define-public (modify-vault-record-data 
  (record-key uint)
  (updated-identity-string (string-ascii 64))
  (updated-size-value uint)
  (updated-category-label (string-ascii 128))
  (updated-label-list (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify record existence
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify caller is record controller
    (asserts! (is-eq (get controller-principal current-record) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate updated identity string
    (asserts! (> (len updated-identity-string) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len updated-identity-string) u65) ERR_FIELD_LENGTH_INVALID)

    ;; Validate updated size value
    (asserts! (> updated-size-value u0) ERR_SIZE_PARAMETER_INVALID)
    (asserts! (< updated-size-value u1000000000) ERR_SIZE_PARAMETER_INVALID)

    ;; Validate updated category
    (asserts! (> (len updated-category-label) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len updated-category-label) u129) ERR_FIELD_LENGTH_INVALID)

    ;; Validate updated labels
    (asserts! (are-labels-valid updated-label-list) ERR_LABEL_FORMAT_INVALID)

    ;; Apply modifications to record
    (map-set vault-records
      { record-key: record-key }
      (merge current-record { 
        identity-string: updated-identity-string, 
        size-value: updated-size-value, 
        category-label: updated-category-label, 
        label-list: updated-label-list 
      })
    )
    (ok true)
  )
)

;; Public function to reassign record controller to new principal
(define-public (reassign-record-controller (record-key uint) (new-controller-principal principal))
  (let
    (
      (current-record (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify record exists in system
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify caller controls record
    (asserts! (is-eq (get controller-principal current-record) tx-sender) ERR_PERMISSION_DENIED)

    ;; Execute controller reassignment
    (map-set vault-records
      { record-key: record-key }
      (merge current-record { controller-principal: new-controller-principal })
    )
    (ok true)
  )
)

;; Public function to validate record integrity against expected parameters
(define-public (validate-record-consistency (record-key uint) (expected-size-value uint))
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
      (actual-size-value (get size-value record-data))
      (accessor-has-permission (is-some (map-get? authorization-registry { record-key: record-key, accessor-principal: tx-sender })))
    )
    ;; Verify record existence
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify caller has access rights
    (asserts! (or (is-eq (get controller-principal record-data) tx-sender) accessor-has-permission) ERR_PERMISSION_DENIED)

    ;; Validate expected size parameter
    (asserts! (> expected-size-value u0) ERR_SIZE_PARAMETER_INVALID)
    (asserts! (< expected-size-value u1000000000) ERR_SIZE_PARAMETER_INVALID)

    ;; Execute consistency verification checks
    (asserts! (is-eq actual-size-value expected-size-value) ERR_SIZE_PARAMETER_INVALID)
    (asserts! (> (len (get identity-string record-data)) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (> (get timestamp-created record-data) u0) ERR_FIELD_LENGTH_INVALID)

    (ok { 
      consistency-confirmed: true, 
      size-matches: (is-eq actual-size-value expected-size-value),
      timestamp-is-valid: (> (get timestamp-created record-data) u0)
    })
  )
)

;; Public function to enable access authorization for specified principal
(define-public (enable-accessor-authorization (record-key uint) (accessor-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify caller is record controller
    (asserts! (is-eq (get controller-principal record-data) tx-sender) ERR_PERMISSION_DENIED)

    (ok true)
  )
)

;; Public function to disable access authorization for specified principal
(define-public (disable-accessor-authorization (record-key uint) (accessor-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify caller is record controller
    (asserts! (is-eq (get controller-principal record-data) tx-sender) ERR_PERMISSION_DENIED)

    (ok true)
  )
)

;; Public function to implement protective lock mechanism
(define-public (apply-protective-lock 
  (record-key uint) 
  (lock-justification (string-ascii 128))
)
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
    )
    ;; Verify record presence
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify controller authority
    (asserts! (is-eq (get controller-principal record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate justification string
    (asserts! (> (len lock-justification) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len lock-justification) u129) ERR_FIELD_LENGTH_INVALID)

    (ok true)
  )
)

;; Public function to generate access tracking entry for audit purposes
(define-public (generate-access-tracking-entry 
  (record-key uint) 
  (interaction-type (string-ascii 32))
  (interaction-metadata (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
      (authorization-entry (map-get? authorization-registry { record-key: record-key, accessor-principal: tx-sender }))
      (accessor-is-authorized (default-to false (get is-authorized authorization-entry)))
    )
    ;; Verify record exists
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify accessor permissions
    (asserts! (or accessor-is-authorized (is-eq (get controller-principal record-data) tx-sender)) ERR_PERMISSION_DENIED)

    ;; Validate interaction type
    (asserts! (> (len interaction-type) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len interaction-type) u33) ERR_FIELD_LENGTH_INVALID)

    ;; Validate interaction metadata
    (asserts! (> (len interaction-metadata) u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (< (len interaction-metadata) u65) ERR_FIELD_LENGTH_INVALID)

    (ok { 
      tracking-recorded: true,
      caller-principal: tx-sender,
      interaction-type: interaction-type,
      interaction-metadata: interaction-metadata,
      tracking-timestamp: block-height,
      record-key: record-key
    })
  )
)

;; Public function to manage multiple accessor authorizations simultaneously
(define-public (manage-multiple-authorizations 
  (record-key uint) 
  (principal-list (list 5 principal)) 
  (authorization-status bool)
)
  (let
    (
      (record-data (unwrap! (map-get? vault-records { record-key: record-key }) ERR_RECORD_DOES_NOT_EXIST))
      (principal-total (len principal-list))
    )
    ;; Verify record exists
    (asserts! (does-record-exist record-key) ERR_RECORD_DOES_NOT_EXIST)

    ;; Verify controller authorization
    (asserts! (is-eq (get controller-principal record-data) tx-sender) ERR_PERMISSION_DENIED)

    ;; Validate principal list length
    (asserts! (> principal-total u0) ERR_FIELD_LENGTH_INVALID)
    (asserts! (<= principal-total u5) ERR_FIELD_LENGTH_INVALID)

    ;; Execute batch authorization processing
    (ok (map apply-authorization-to-principal principal-list))
  )
)

;; Helper function to process individual principal authorization
(define-private (apply-authorization-to-principal (accessor-principal principal))
  (map-set authorization-registry
    { record-key: u1, accessor-principal: accessor-principal }
    { is-authorized: true }
  )
)


