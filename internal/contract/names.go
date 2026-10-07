package contract

// The names below are frozen at stage 0. Other teams' code carries them, so a
// change is a breaking change to the contract. docs/spec is the prose form and
// a test keeps the two in step.

// Core fields set by the emitter.
const (
	FieldID              = "id"
	FieldClass           = "class"
	FieldClassVersion    = "class_version"
	FieldTenant          = "tenant"
	FieldSourceID        = "source_id"
	FieldEmitterInstance = "emitter_instance"
	FieldEmitterSeq      = "emitter_seq"
	FieldEventTime       = "event_time"
	FieldPrincipal       = "principal"
	FieldAction          = "action"
	FieldOutcome         = "outcome"
	FieldResource        = "resource"
	FieldAuthority       = "authority"
	FieldCorrelation     = "correlation"
	FieldExtension       = "extension"
	FieldPayloadRef      = "payload_ref"
	FieldPayloadHash     = "payload_hash"
	FieldRedactions      = "redactions"
	// FieldEmitterSignature is added by the collector, after redaction. It
	// shows which enrolled emitter authored the event.
	FieldEmitterSignature = "emitter_signature"
)

// Core fields stamped at ingest. An emitter must not set them.
const (
	FieldSourceClass    = "source_class"
	FieldRetentionClass = "retention_class"
	FieldFailClosed     = "fail_closed"
	FieldReceiptTime    = "receipt_time"
	FieldIngestSeq      = "ingest_seq"
	FieldSegment        = "segment"
	FieldLeafHash       = "leaf_hash"
)

// Fields of the correlation object.
const (
	CorrTraceID   = "trace_id"
	CorrSpanID    = "span_id"
	CorrChainID   = "chain_id"
	CorrRequestID = "request_id"
)

var (
	EmitterFields = []string{
		FieldID, FieldClass, FieldClassVersion, FieldTenant, FieldSourceID,
		FieldEmitterInstance, FieldEmitterSeq, FieldEventTime, FieldPrincipal,
		FieldAction, FieldOutcome, FieldResource, FieldAuthority,
		FieldCorrelation, FieldExtension, FieldPayloadRef, FieldPayloadHash,
		FieldRedactions, FieldEmitterSignature,
	}
	IngestFields = []string{
		FieldSourceClass, FieldRetentionClass, FieldFailClosed,
		FieldReceiptTime, FieldIngestSeq, FieldSegment, FieldLeafHash,
	}
	CorrelationFields = []string{CorrTraceID, CorrSpanID, CorrChainID, CorrRequestID}

	Outcomes         = []string{"attempted", "allowed", "denied", "succeeded", "failed"}
	PrincipalKinds   = []string{"human", "agent", "sub-agent", "service"}
	SourceClasses    = []string{"observed", "attested", "derived", "absent"}
	RetentionClasses = []string{"control", "execution", "payload", "derived"}
)

// OTLP log record mapping.
const (
	OTLPAttrID           = "audit.id"
	OTLPAttrClassVersion = "audit.class_version"
	OTLPAttrTenant       = "audit.tenant"
	OTLPAttrSeq          = "audit.seq"
	OTLPAttrPrincipal    = "audit.principal"
	OTLPAttrAction       = "audit.action"
	OTLPAttrOutcome      = "audit.outcome"
	OTLPAttrResource     = "audit.resource"
	OTLPAttrAuthority    = "audit.authority"
	OTLPAttrChainID      = "audit.chain_id"
	OTLPAttrRequestID    = "audit.request_id"
	OTLPAttrPayloadRef   = "audit.payload_ref"
	OTLPAttrPayloadHash  = "audit.payload_hash"
	OTLPAttrRedactions   = "audit.redactions"
	OTLPAttrSigKeyID     = "audit.sig_key_id"
	OTLPAttrSig          = "audit.sig"

	OTLPResourceSourceID        = "service.name"
	OTLPResourceEmitterInstance = "service.instance.id"
)

var OTLPNames = []string{
	OTLPAttrID, OTLPAttrClassVersion, OTLPAttrTenant, OTLPAttrSeq,
	OTLPAttrPrincipal, OTLPAttrAction, OTLPAttrOutcome, OTLPAttrResource,
	OTLPAttrAuthority, OTLPAttrChainID, OTLPAttrRequestID, OTLPAttrPayloadRef,
	OTLPAttrPayloadHash, OTLPAttrRedactions, OTLPAttrSigKeyID, OTLPAttrSig, OTLPResourceSourceID,
	OTLPResourceEmitterInstance,
}

// Correlation convention.
const (
	HeaderTraceparent = "traceparent"
	HeaderTracestate  = "tracestate"
	HeaderBaggage     = "baggage"
	HeaderChainID     = "audit-chain-id"
	BaggageChainID    = "audit.chain_id"
)

var CorrelationNames = []string{
	HeaderTraceparent, HeaderTracestate, HeaderBaggage, HeaderChainID, BaggageChainID,
}

// CloudEvents attribute for each core field that has one.
var CloudEventsNames = map[string]string{
	FieldID:        "id",
	FieldSourceID:  "source",
	FieldClass:     "type",
	FieldEventTime: "time",
	FieldResource:  "subject",
	FieldExtension: "data",
}

// Fields of the emitter_signature object and of a redaction envelope.
const (
	SigKeyID = "key_id"
	SigValue = "sig"

	EnvelopeAlg   = "enc"
	EnvelopeKeyID = "key_id"
	EnvelopeData  = "ct"
	// EnvelopeAlgorithm is the one algorithm a redaction envelope may name.
	EnvelopeAlgorithm = "x25519-xsalsa20-poly1305"
)

// PayloadHashPrefix starts every payload hash; lowercase hex follows.
const PayloadHashPrefix = "sha256:"
