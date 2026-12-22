// Package plaincoraza runs the OWASP CRS with Coraza's own net/http
// middleware, set up as the Coraza and coraza-coreruleset documentation
// show, without anything of PrismWAF. It exists only to compare PrismWAF
// with it: see docs/coraza-comparison.md.
package plaincoraza

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
)

// Config sets what differs between the compared configurations.
type Config struct {
	// ParanoiaLevel is the CRS blocking paranoia level; 0 means 1.
	ParanoiaLevel int
	// MaxArgs sets SecArgumentsLimit; 0 keeps Coraza's default, 1000.
	MaxArgs int
	// RulesAfter are SecLang files loaded after the CRS, e.g. exclusions.
	RulesAfter []string
	// AuditLog is the file of the audit log; "" turns it off.
	AuditLog string
}

// Wrap returns next behind Coraza with the CRS.
func Wrap(next http.Handler, cfg Config) (http.Handler, error) {
	var b strings.Builder
	// The setup of the coraza-coreruleset README.
	b.WriteString("Include @coraza.conf-recommended\n")
	b.WriteString("Include @crs-setup.conf.example\n")
	b.WriteString("SecRuleEngine On\n")
	// As PrismWAF: requests only. The recommended configuration also
	// buffers and inspects response bodies.
	b.WriteString("SecResponseBodyAccess Off\n")
	if cfg.AuditLog != "" {
		fmt.Fprintf(&b, "SecAuditLog %s\nSecAuditLogFormat JSON\n", cfg.AuditLog)
	} else {
		b.WriteString("SecAuditEngine Off\n")
	}
	if cfg.ParanoiaLevel > 0 {
		fmt.Fprintf(&b, `SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`+"\n", cfg.ParanoiaLevel)
	}
	if cfg.MaxArgs > 0 {
		fmt.Fprintf(&b, "SecArgumentsLimit %d\n", cfg.MaxArgs)
	}
	b.WriteString("Include @owasp_crs/*.conf\n")
	for _, f := range cfg.RulesAfter {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(b.String()))
	if err != nil {
		return nil, err
	}
	return txhttp.WrapHandler(waf, next), nil
}
