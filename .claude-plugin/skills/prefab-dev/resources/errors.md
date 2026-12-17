# Error Handling

Prefab provides an enhanced error package with stack traces, gRPC codes, HTTP status codes, and structured log fields.

## Basic Error Creation

```go
import (
    "github.com/dpup/prefab/errors"
    "google.golang.org/grpc/codes"
)

// Simple error with stack trace (code Unknown: clients see "internal error")
err := errors.New("something went wrong")

// Error with gRPC code (client-facing code: clients see "invalid input")
err := errors.NewC("invalid input", codes.InvalidArgument)

// Wrap existing error (its text is logged, never sent to clients)
err := errors.Wrap(existingErr, 0)

// Add gRPC code to existing error
err = errors.WithCode(err, codes.NotFound)

// Set the message clients see, whatever the code
err = errors.WithUserPresentableMessage(err, "Resource not found")

// Override HTTP status code
err = errors.WithHTTPStatusCode(err, 404)
```

## Errors Are Immutable

An `*errors.Error` never changes after it is created. `Wrap`, `WrapPrefix`, `Append` and every `With...` method return a modified **copy**, so the result must be used:

```go
var ErrNotFound = errors.NewC("record not found", codes.NotFound)

// Safe: ErrNotFound itself is not modified, and each call gets its own error.
return errors.Wrap(ErrNotFound, 0).Append("id=" + id).WithLogField("id", id)

// Wrong: the result is discarded, err is unchanged.
err.WithCode(codes.NotFound)

// Right.
err = err.WithCode(codes.NotFound)
```

A copy keeps the identity of the error it came from, so `errors.Is(err, ErrNotFound)` is true however many calls were chained (with this package's `Is` and the standard library's). Compare with `errors.Is`, never with `==`: `errors.Wrap(ErrNotFound, 0) == ErrNotFound` is false. A copy also keeps the original stack trace; use `errors.Mark(err, 0)` to record a new one.

## What Clients See

Prefab never sends the text of a wrapped error to a client. One function,
`errors.ClientStatus`, chooses the code and message for every response path
(native gRPC, the gRPC Gateway, and `WithJSONHandler` handlers). The full
error, with its stack trace and log fields, is written to the server log.

| The error returned by the handler | Client receives |
| --- | --- |
| Has a message set with `WithUserPresentableMessage` | That message, whatever the code |
| Code is `Unknown`, `Internal`, `DataLoss`, `Unavailable` or `DeadlineExceeded` | A generic message: `internal error`, `service unavailable`, `deadline exceeded` |
| Any other code, with a message you authored for clients | The authored message |
| Any other code, with nothing authored for clients | A generic message for the code, e.g. `not found` |
| A plain Go error, or an unknown error type | `internal error` (code `Unknown`) |
| `context.DeadlineExceeded` / `context.Canceled`, bare or wrapped with `%w` | `deadline exceeded` (`DeadlineExceeded`, 504) / `request canceled` (`Canceled`, 499) |
| A `status.Error` with a client-facing code | Passed through (without `DebugInfo` details) |
| A `status.Error` with one of the server-fault codes above | The generic message, details dropped |

A message is authored **for clients** when it is written while the error has a
client-facing code: the text passed to `errors.NewC` or `errors.Codef` with
such a code, and a prefix added with `errors.WrapPrefix` to an error that
already has one. These are never shown:

- the text of an error value you wrap (`Wrap`, `WrapPrefix`, `NewC(err, ...)`,
  `WithCode(err, ...)`)
- the message of a `Codef` call that uses `%w`
- text added with `Append`
- anything written while the error had a server-fault code or no code
  (`errors.New`, `errors.Errorf`, `errors.NewC(..., codes.Internal)`), even if
  the error is given a client-facing code afterwards

```go
errors.NewC("upload: too many files", codes.InvalidArgument)        // "upload: too many files"
errors.Codef(codes.NotFound, "no user %q", id)                      // `no user "42"`
errors.Wrap(dbErr, 0).WithCode(codes.NotFound)                      // "not found"
errors.NewC(dbErr, codes.NotFound)                                  // "not found"
errors.Codef(codes.NotFound, "no user: %w", dbErr)                  // "not found"
errors.New("pool exhausted")                                        // "internal error"
errors.New("pool exhausted").WithCode(codes.NotFound)               // "not found"
errors.WrapPrefix(dbErr, "user lookup", 0).WithCode(codes.NotFound) // "not found"
errors.WrapPrefix(errors.WithCode(dbErr, codes.NotFound), "user lookup", 0) // "user lookup"
errors.Wrap(dbErr, 0)                                               // "internal error"
errors.Wrap(dbErr, 0).WithUserPresentableMessage("Try again soon")  // "Try again soon"
```

To give a wrapped error a client message, add it once the code is set: a
`WrapPrefix` around the coded error, or `WithUserPresentableMessage`. Anything
you format into an authored message with `%s` or `%v` is part of the message,
so don't format internal errors into the message of an error that has a
client-facing code.

Details added with `WithDetails` are sent to clients, except
`google.rpc.DebugInfo`, which is always removed. The HTTP status of an error
is always in the 400 to 599 range: a `WithHTTPStatusCode` outside it is ignored.

When the client is sent something other than the error's own text, the log
entry for the request has an `error.client_message` field with what the client
received.

For local development, `server.exposeErrorDetails: true` (or
`prefab.WithExposeErrorDetails(true)`) returns the full error text on gRPC,
gRPC Gateway and JSON handler responses instead. It logs a warning at startup
and must not be enabled in production.

Custom HTTP handlers that write their own error responses should use
`errors.ClientStatus(err).Message()` rather than `err.Error()`.

## Adding Log Fields

Attach structured log fields that the logging middleware automatically unpacks:

```go
// Add a single field
err := errors.New("database connection failed").
    WithLogField("database", "users_db")

// Add multiple fields
err := errors.New("payment processing failed").WithLogFields(map[string]interface{}{
    "user_id":    req.UserId,
    "payment_id": payment.ID,
    "amount":     payment.Amount,
})

// Chain with other error methods
err := errors.NewC("validation failed", codes.InvalidArgument).
    WithLogField("field", "email").
    WithUserPresentableMessage("Invalid email address")

// Add fields to existing errors
if err := processPayment(payment); err != nil {
    return errors.WithLogField(err, "payment_id", payment.ID)
}
```

## Common Patterns

### Database Errors

```go
func (s *Server) GetDocument(ctx context.Context, req *pb.GetDocRequest) (*pb.Document, error) {
    doc, err := s.db.GetDocument(req.DocumentId)
    if err != nil {
        if err == sql.ErrNoRows {
            return nil, errors.NewC("document not found", codes.NotFound).
                WithLogField("document_id", req.DocumentId).
                WithUserPresentableMessage("Document not found")
        }
        return nil, errors.Wrap(err, 0).
            WithCode(codes.Internal).
            WithLogField("document_id", req.DocumentId).
            WithUserPresentableMessage("Failed to retrieve document")
    }
    return doc, nil
}
```

### External API Errors

```go
func (s *Server) ProcessPayment(ctx context.Context, req *pb.PaymentRequest) (*pb.Payment, error) {
    resp, err := s.paymentClient.Charge(ctx, req)
    if err != nil {
        return nil, errors.Wrap(err, 0).
            WithCode(codes.Internal).
            WithLogFields(map[string]interface{}{
                "provider":    "stripe",
                "amount":      req.Amount,
                "customer_id": req.CustomerId,
            }).
            WithUserPresentableMessage("Payment processing failed")
    }
    return resp, nil
}
```

### Validation Errors

```go
func validateUser(user *User) error {
    if user.Email == "" {
        return errors.NewC("email is required", codes.InvalidArgument).
            WithLogField("user_id", user.ID).
            WithUserPresentableMessage("Email address is required")
    }

    if !emailRegex.MatchString(user.Email) {
        return errors.NewC("invalid email format", codes.InvalidArgument).
            WithLogField("email_value", user.Email).
            WithUserPresentableMessage("Invalid email address format")
    }

    return nil
}
```

## Log Output

When an error with log fields is returned, the logging middleware outputs:

```json
{
  "level": "error",
  "msg": "finished call with code Internal",
  "error.type": "*errors.Error",
  "error.http_status": 500,
  "error.message": "database connection timeout",
  "error.stack_trace": ["server.go:123", "handler.go:45"],
  "user_id": "usr_123",
  "order_type": "subscription"
}
```

## Best Practices

1. **Add contextual fields** for debugging and observability
2. **Don't log sensitive data** (passwords, tokens)
3. **Use consistent field names** across your application
4. **Add fields at the point of error creation**
5. **Separate user-facing messages** from internal error details: wrap the cause, and author the client message with `WrapPrefix`, `Codef` or `WithUserPresentableMessage`
6. **Use meaningful field names** that are searchable in logs
