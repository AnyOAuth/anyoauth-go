# github.com/AnyOAuth/anyoauth-go

Google and GitHub login for your app. [Quickstart](https://anyoauth.com/docs/) · [Frontend integrations](https://anyoauth.com/docs/frontend-integrations/) · [Custom integration](https://anyoauth.com/docs/custom-integration/)

## Install

Go 1.22+: run `go mod edit -replace github.com/AnyOAuth/anyoauth-go=/absolute/path/to/anyoauth-go`, then `go get github.com/AnyOAuth/anyoauth-go` in your app.

The new helpers are in the updated source; initial published `0.1.0` packages predate them. Registry publication and GitHub source distribution are separate steps.

## Custom backend integration

Register your exact callback and keep credentials on your backend. This SDK exposes the two manual methods; the managed router currently ships in the Node SDK.

### Start login

```go
package main

import (
  "os"
  anyoauth "github.com/AnyOAuth/anyoauth-go"
)

func env(key, fallback string) string { if v := os.Getenv(key); v != "" { return v }; return fallback }

func main() {

// After this call, save loginAttempt in the browser-bound server session, persist it, then redirect to url.
client, err := anyoauth.NewClient(env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"), env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), env("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"))
if err != nil { panic(err) }
login, err := client.StartLogin(map[string]any{"provider": "google", "redirectUri": env("ANYOAUTH_REDIRECT_URI", "https://your-app.example/auth/callback")})
if err != nil { panic(err) }
_ = login
}
```

Save `loginAttempt` in the initiating browser's server session, persist it, then redirect to `url`.

### Complete login

```go
package main

import (
  "os"
  anyoauth "github.com/AnyOAuth/anyoauth-go"
)

func env(key, fallback string) string { if v := os.Getenv(key); v != "" { return v }; return fallback }

func main() {

// Inside your callback route: session is the initiating browser's server-side session.
// pendingLogin is the loginAttempt you saved before redirecting. Reject a missing session/attempt.
client, err := anyoauth.NewClient(env("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"), env("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), env("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"))
if err != nil { panic(err) }
result, err := client.CompleteLogin(map[string]any{"loginAttempt": session["pendingLogin"]})
if err != nil { panic(err) }
_ = result
}
```

Here `session.pendingLogin` (or its language equivalent) is the saved attempt, not a global value. Keep it for `pending`; clear it for terminal results. Only `succeeded` with `profile` creates your application's session. Use `profile.subject` as the user key, rotate your session ID, and destroy that session on logout. Names and emails may be null.

Attempts expire in ten minutes and terminal results are one-time. On an uncertain retrieval failure, start again rather than automatically retrying. [Custom integration guide](https://anyoauth.com/docs/custom-integration/).

## Reference and compatibility

[sdk.json](sdk.json) defines public methods, inputs, outputs and supported managed integrations. [schema.json](schema.json) contains HTTP and SDK models. Field names stay camelCase; methods use the language's normal casing. Existing SDK methods and HTTP payloads remain compatible.

- `StartLogin`
- `CompleteLogin`
- `GetProfile`
- `GetProviders`
- `RevokeProfileToken`
- `CreateLoginAttempt`
- `CreateLoginURL`
- `ValidateLoginCallback`

## Verify

Run `node verify.mjs` with the native toolchain installed. Tests use local fixtures, not production credentials.

License: MIT.

## Source and releases

Repository: https://github.com/AnyOAuth/anyoauth-go

Initial source prerelease: https://github.com/AnyOAuth/anyoauth-go/releases/tag/v0.2.0. See the installation section for availability of the new API. Source is generated in the AnyOAuth monorepo; propose changes there so every language stays aligned. Registry publication and GitHub distribution are separate release steps.
