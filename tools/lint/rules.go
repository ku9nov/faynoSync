// Rules for golangci-lint (ruleguard), see .golangci.yml. Not part of the server binary.
package lint

import "github.com/quasilyte/go-ruleguard/dsl"

func serverErrorText(m dsl.Matcher) {
	m.Match(
		`$c.JSON($status, $body)`,
		`$c.AbortWithStatusJSON($status, $body)`,
		`$c.IndentedJSON($status, $body)`,
		`$c.String($status, $*body)`,
	).
		Where(m["status"].Value.Int() >= 500 && (m["body"].Contains(`err`) || m["body"].Contains(`$_.Error()`))).
		Report(`5xx response exposes the error text: log it with logrus and answer with a fixed message or apierr.Respond`)

	m.Match(
		`$c.JSON($status, gin.H{$*_, $_: fmt.Sprintf($_, $err, $*_), $*_})`,
		`$c.JSON($status, gin.H{$*_, $_: fmt.Sprintf($_, $*_, $err), $*_})`,
		`$c.AbortWithStatusJSON($status, gin.H{$*_, $_: fmt.Sprintf($_, $err, $*_), $*_})`,
		`$c.AbortWithStatusJSON($status, gin.H{$*_, $_: fmt.Sprintf($_, $*_, $err), $*_})`,
		`$c.String($status, $_, $err, $*_)`,
		`$c.String($status, $_, $*_, $err)`,
	).
		Where(m["status"].Value.Int() >= 500 && m["err"].Type.Implements(`error`)).
		Report(`5xx response exposes the error text: log it with logrus and answer with a fixed message or apierr.Respond`)
}

func rawErrorInBody(m dsl.Matcher) {
	m.Import("github.com/gin-gonic/gin")
	m.Match(
		`gin.H{$_: $err, $*_}`,
		`gin.H{$_, $_: $err, $*_}`,
		`gin.H{$_, $_, $_: $err, $*_}`,
		`gin.H{$_, $_, $_, $_: $err, $*_}`,
		`gin.H{$*_, $_: $err}`,
	).
		Where(m["err"].Type.Implements(`error`)).
		Report(`$err is serialized as {}: put a message in the response instead of the error value`)
}
