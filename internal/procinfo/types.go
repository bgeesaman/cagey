package procinfo

// ClientProcessInfo represents local process metadata attributed to an inbound loopback socket.
type ClientProcessInfo struct {
	PID               int      `json:"pid"`
	PPID              int      `json:"ppid"`
	ExePath           string   `json:"exePath"`
	Binary            string   `json:"binary"`
	Argv              []string `json:"argv"`
	Cwd               string   `json:"cwd"`
	CageySessionID    string   `json:"cageySessionId,omitempty"`
	CageyHarness      string   `json:"cageyHarness,omitempty"`
	CageyToolCallID   string   `json:"cageyToolCallId,omitempty"`
	CageyWorkspace    string   `json:"cageyWorkspace,omitempty"`
	CageyProxyToken   string   `json:"-"` // in-memory only; NEVER serialize or log to SQLite
	AgyConversationID string   `json:"agyConversationId,omitempty"`
	AgyRootConvID     string   `json:"agyRootConversationId,omitempty"`
	AgyToolCallID     string   `json:"agyToolCallId,omitempty"`
	AgyLSAddress      string   `json:"-"` // in-memory only; never persisted
	AgyCSRFToken      string   `json:"-"` // in-memory only; NEVER serialize or log to SQLite
}

// Resolver maps a loopback TCP client (srcPort -> dstPort) to its owning process.
type Resolver interface {
	ResolveLoopbackClient(srcPort uint16, dstPort uint16) (*ClientProcessInfo, error)
}

type NoopResolver struct{}

func (NoopResolver) ResolveLoopbackClient(uint16, uint16) (*ClientProcessInfo, error) {
	return nil, nil
}

type FuncResolver func(srcPort uint16, dstPort uint16) (*ClientProcessInfo, error)

func (f FuncResolver) ResolveLoopbackClient(srcPort uint16, dstPort uint16) (*ClientProcessInfo, error) {
	return f(srcPort, dstPort)
}
