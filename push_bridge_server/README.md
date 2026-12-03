# Push Bridge Server

Legacy Go push-bridge scaffold (Task 10), with mutable registrations in process
memory; registrations are lost on restart. It is not stateless.

The supplied `main.go` wires no operational relay client and uses `LogSender`
instead of an FCM/APNs sender. The interfaces describe relay subscriptions and
wake-up notifications, not a working deployed notification service. The
separate Node/Web Push companion in `push_bridge/` uses a JSON-file registry.
