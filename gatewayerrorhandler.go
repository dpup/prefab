package prefab

import (
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/protobuf/types/known/anypb"
)

// monkeyPatcher wraps a GRPC Gateway Marshaller and hijacks the marshalling
// of the grpc Status proto, to output our own error type. See
// errorPresenter.gatewayErrorHandler for where it is installed.
type monkeypatcher struct {
	runtime.Marshaler
}

func (m *monkeypatcher) Marshal(v interface{}) ([]byte, error) {
	if s, ok := v.(grpcStatusProto); ok {
		v = &CustomErrorResponse{
			Code:     s.GetCode(),
			CodeName: code.Code_name[s.GetCode()],
			Message:  s.GetMessage(),
			Details:  s.GetDetails(),
		}
	}
	return m.Marshaler.Marshal(v)
}

// Satisfies the interface exposed by the GRPC status proto, which in the
// context of the GRPC Gateway is a private type.
type grpcStatusProto interface {
	GetCode() int32
	GetMessage() string
	GetDetails() []*anypb.Any
}
