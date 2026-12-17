package prefab

import (
	"encoding/json"
	"net/http"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/protobuf/proto"
)

// JSONHandler are regular HTTP handlers that return a response that should be
// encoded in a similar fashion to a gRPC Gateway response.
//
// If the return value is a proto.Message, it will be marshaled using the same
// JSON marshaler as the gRPC Gateway.
type JSONHandler func(req *http.Request) (any, error)

func wrapJSONHandler(fn JSONHandler, presenter errorPresenter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := execJSONHandler(fn, w, r)
		if err != nil {
			// The full error is only ever logged. The client receives the status
			// chosen by the presenter, as it would from a gRPC handler.
			// TODO: Log warning and error based on status code.
			logging.Errorw(r.Context(), "JSON handler error", presenter.errorLogFields(err,
				"req.method", r.Method, "req.url", r.URL.String())...)

			st := presenter.status(err).Proto()
			b, ferr := JSONMarshalOptions.Marshal(&CustomErrorResponse{
				Code:     st.GetCode(),
				CodeName: code.Code_name[st.GetCode()],
				Message:  st.GetMessage(),
				Details:  st.GetDetails(),
			})
			if ferr != nil {
				http.Error(w, "error encoding response", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			// Always an error status, see errors.HTTPStatusCode.
			w.WriteHeader(errors.HTTPStatusCode(err))
			w.Write(b)
		}
	})
}

func execJSONHandler(fn JSONHandler, w http.ResponseWriter, r *http.Request) error {
	// Execute the handler.
	resp, err := fn(r)
	if err != nil {
		return err
	}

	// If the response is a proto.Message, marshal it using the JSON marshaler.
	var b []byte
	if pb, ok := resp.(proto.Message); ok {
		b, err = JSONMarshalOptions.Marshal(pb)
	} else {
		b, err = json.Marshal(resp)
	}
	if err != nil {
		return err
	}

	w.WriteHeader(http.StatusOK)
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)

	return nil
}
