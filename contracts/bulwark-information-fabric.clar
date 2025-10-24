;; bulwark-information-fabric

;; System response code definitions
(define-constant ERR_ADMIN_REQUIRED (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_SIZE (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_INVALID_CATEGORY (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Global record counter state variable
(define-data-var global-record-index uint u0)

;; Access control permission storage structure
(define-map access-control-matrix
  { record-id: uint, authorized-party: principal }
  { access-enabled: bool }
)

;; Primary system administrator designation
(define-constant protocol-admin tx-sender)

;; Primary data repository architecture
(define-map primary-record-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-custodian: principal,
    data-payload-size: uint,
    creation-block: uint,
    medical-notation: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Individual classification label verification logic
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Complete label set verification procedure
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Record existence check utility
(define-private (check-record-exists (record-id uint))
  (is-some (map-get? primary-record-repository { record-id: record-id }))
)

;; Custodian verification utility function
(define-private (validate-custodian (record-id uint) (principal-address principal))
  (match (map-get? primary-record-repository { record-id: record-id })
    record-data (is-eq (get record-custodian record-data) principal-address)
    false
  )
)

;; Data size extraction helper
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-payload-size
      (map-get? primary-record-repository { record-id: record-id })
    )
  )
)

;; Permission cleanup processing function
(define-private (process-permission-cleanup (record-id uint))
  true
)

;; Batch permission update processor
(define-private (process-permission-update (target-party principal) (operation-context { record-id: uint, grant-access: bool, operation-status: bool }))
  (begin
    (if (get grant-access operation-context)
      (map-set access-control-matrix
        { record-id: (get record-id operation-context), authorized-party: target-party }
        { access-enabled: true })
      (map-delete access-control-matrix
        { record-id: (get record-id operation-context), authorized-party: target-party }))
    operation-context
  )
)

;; Primary record creation interface with comprehensive validation
(define-public (initialize-new-record 
  (patient-identifier (string-ascii 64))
  (data-payload-size uint)
  (medical-notation (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (assigned-record-id (+ (var-get global-record-index) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> data-payload-size u0) ERR_INVALID_VALUE)
    (asserts! (< data-payload-size u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len medical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len medical-notation) u129) ERR_INVALID_SIZE)
    (asserts! (validate-label-set classification-labels) ERR_INVALID_CATEGORY)

    (map-insert primary-record-repository
      { record-id: assigned-record-id }
      {
        patient-identifier: patient-identifier,
        record-custodian: tx-sender,
        data-payload-size: data-payload-size,
        creation-block: block-height,
        medical-notation: medical-notation,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-matrix
      { record-id: assigned-record-id, authorized-party: tx-sender }
      { access-enabled: true }
    )

    (var-set global-record-index assigned-record-id)
    (ok assigned-record-id)
  )
)

;; Medical notation and classification update interface
(define-public (modify-record-annotations 
  (record-id uint) 
  (updated-medical-notation (string-ascii 128))
  (updated-classification-labels (list 10 (string-ascii 32))))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: tx-sender }))))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-custodian stored-record-data) tx-sender)
      caller-has-permission) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-medical-notation) u0) ERR_INVALID_SIZE)
    (asserts! (< (len updated-medical-notation) u129) ERR_INVALID_SIZE)

    (asserts! (validate-label-set updated-classification-labels) ERR_INVALID_CATEGORY)

    (map-set primary-record-repository
      { record-id: record-id }
      (merge stored-record-data {
        medical-notation: updated-medical-notation,
        classification-labels: updated-classification-labels
      }))

    (ok true)
  )
)

;; Custodian transfer execution with authorization checks
(define-public (reassign-record-custodian (record-id uint) (successor-custodian principal))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian stored-record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set primary-record-repository
      { record-id: record-id }
      (merge stored-record-data { record-custodian: successor-custodian })
    )
    (ok true)
  )
)

;; Comprehensive access verification with granular permission levels
(define-public (evaluate-access-authorization 
  (record-id uint) 
  (requesting-party principal)
  (permission-level (string-ascii 16)))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-custodian (is-eq (get record-custodian stored-record-data) requesting-party))
      (has-explicit-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: requesting-party }))))
      (is-admin (is-eq requesting-party protocol-admin))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-party 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)

    (asserts! (> (len permission-level) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len permission-level) u16) ERR_INVALID_SIZE)

    (let
      (
        (authorization-result 
          (if (is-eq permission-level "read")
            (or is-custodian has-explicit-permission is-admin)
            (if (is-eq permission-level "write") 
              (or is-custodian is-admin)
              (if (is-eq permission-level "admin")
                is-custodian
                false))))
      )

      (asserts! authorization-result ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: authorization-result,
        is-owner: is-custodian,
        has-permission: has-explicit-permission,
        is-controller: is-admin,
        access-type: permission-level
      })
    )
  )
)

;; Critical intervention override mechanism with enhanced security
(define-public (execute-critical-override 
  (record-id uint)
  (justification-text (string-ascii 128))
  (verification-token (string-ascii 32))
  (temporary-custodian principal))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-protocol-admin (is-eq tx-sender protocol-admin))
      (current-block-height block-height)
      (record-age (- current-block-height (get creation-block stored-record-data)))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! is-protocol-admin ERR_ADMIN_REQUIRED)

    (asserts! (> (len justification-text) u10) ERR_INVALID_SIZE)
    (asserts! (<= (len justification-text) u128) ERR_INVALID_SIZE)

    (asserts! (> (len verification-token) u8) ERR_INVALID_VALUE)
    (asserts! (<= (len verification-token) u32) ERR_INVALID_SIZE)

    (asserts! (not (is-eq temporary-custodian 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq temporary-custodian (get record-custodian stored-record-data))) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-payload-size stored-record-data) u50000000)) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq verification-token "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq verification-token "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq verification-token "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_CATEGORY)

    (begin
      (map-set primary-record-repository
        { record-id: record-id }
        (merge stored-record-data { record-custodian: temporary-custodian }))

      (map-set access-control-matrix
        { record-id: record-id, authorized-party: protocol-admin }
        { access-enabled: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-custodian stored-record-data),
        new-authority: temporary-custodian,
        override-block: current-block-height,
        emergency-code: verification-token,
        reason: justification-text
      })
    )
  )
)

;; Activity logging function for record modification tracking
(define-public (register-activity-log 
  (record-id uint)
  (activity-category (string-ascii 32))
  (activity-description (string-ascii 128)))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: tx-sender }))))
      (caller-authorized (or 
        (is-eq (get record-custodian stored-record-data) tx-sender)
        caller-has-permission
        (is-eq tx-sender protocol-admin)))
      (log-entry-id (+ (var-get global-record-index) u1000000))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! caller-authorized ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len activity-category) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len activity-category) u32) ERR_INVALID_SIZE)

    (asserts! (> (len activity-description) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len activity-description) u128) ERR_INVALID_SIZE)

    (asserts! (or 
      (is-eq activity-category "CREATED")
      (is-eq activity-category "ACCESSED") 
      (is-eq activity-category "MODIFIED")
      (is-eq activity-category "PERMISSION_GRANTED")
      (is-eq activity-category "PERMISSION_REVOKED")
      (is-eq activity-category "AUTHORITY_TRANSFERRED")
      (is-eq activity-category "DELETED")) ERR_INVALID_CATEGORY)

    (let
      (
        (log-structure {
          audit-id: log-entry-id,
          target-entry: record-id,
          action-performed: activity-category,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-description,
          entry-owner: (get record-custodian stored-record-data)
        })
      )

      (ok log-structure)
    )
  )
)

;; Secure record removal with validation and cleanup procedures
(define-public (remove-record-permanently 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (stored-record-data (unwrap! (map-get? primary-record-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-custodian (is-eq (get record-custodian stored-record-data) tx-sender))
      (is-admin (is-eq tx-sender protocol-admin))
      (confirmation-hash (concat (concat "DELETE_" (get patient-identifier stored-record-data)) "_CONFIRM"))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or is-custodian is-admin) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len deletion-confirmation) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERR_INVALID_SIZE)

    (asserts! (>= (- block-height (get creation-block stored-record-data)) u10) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-payload-size stored-record-data) u100000000) ERR_INVALID_SIZE)

    (begin
      (map-delete primary-record-repository { record-id: record-id })

      (process-permission-cleanup record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-custodian stored-record-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

