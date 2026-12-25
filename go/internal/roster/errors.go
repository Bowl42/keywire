package roster

type Code string

const (
	CodeSize           Code = "size"
	CodeVersion        Code = "version"
	CodeSignerKey      Code = "signer_key"
	CodeSignature      Code = "signature"
	CodeFieldUnknown   Code = "field_unknown"
	CodeFieldOrder     Code = "field_order"
	CodeFieldDuplicate Code = "field_duplicate"
	CodeWireType       Code = "wire_type"
	CodeVarint         Code = "varint"
	CodeDefaultEncoded Code = "default_encoded"
	CodeTrailing       Code = "trailing"
	CodeKind           Code = "kind"
	CodeFieldMissing   Code = "field_missing"
	CodeFieldForbidden Code = "field_forbidden"
	CodeRange          Code = "range"
	CodeName           Code = "name"
	CodeMeta           Code = "meta"
	CodeEndpoint       Code = "endpoint"
	CodeKey            Code = "key"
	CodeNodeID         Code = "node_id"
	CodePin            Code = "pin"
	CodeGenesis        Code = "genesis"
	CodeNotOwner       Code = "not_owner"
	CodeExpired        Code = "expired"
	CodeLimit          Code = "limit"
	CodePurpose        Code = "purpose"
	CodeData           Code = "data"
	CodeProof          Code = "proof"
	CodeConflict       Code = "conflict"
	CodeNotSigner      Code = "not_signer"
	CodeApp            Code = "app"
	CodeRelayID        Code = "relay_id"
)

type Error struct{ Code Code }

func (e *Error) Error() string { return "roster: " + string(e.Code) }

func fail(code Code) error { return &Error{Code: code} }
