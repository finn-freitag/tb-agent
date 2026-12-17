package hyperv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unicode/utf16"
)

// Runner executes a PowerShell script on the Hyper-V host. Scripts are
// constants of this package; every value they use comes in through args
// (JSON, available as $A), so nothing untrusted is ever interpolated into
// script text. out is the script's stdout (a JSON document or empty).
type Runner interface {
	Run(ctx context.Context, script string, args any) (out []byte, err error)
}

// prelude runs before every script: strict errors, UTF-8 output and the
// arguments object $A from the TB_ARGS environment variable (base64 JSON).
const prelude = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$A = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($env:TB_ARGS)) | ConvertFrom-Json
`

// maxScriptLen keeps -EncodedCommand (UTF-16 + base64: x2.7) below the
// 32767 character command line limit of Windows.
const maxScriptLen = 9000

// psRunner runs scripts with powershell.exe -EncodedCommand.
type psRunner struct{ exe string }

func (r psRunner) Run(ctx context.Context, script string, args any) ([]byte, error) {
	full := prelude + script
	if len(full) > maxScriptLen {
		return nil, fmt.Errorf("hyperv: script too long (%d bytes)", len(full))
	}
	argJSON, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	u := utf16.Encode([]rune(full))
	raw := make([]byte, 0, len(u)*2)
	for _, c := range u {
		raw = append(raw, byte(c), byte(c>>8))
	}
	cmd := exec.CommandContext(ctx, r.exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	cmd.Env = append(os.Environ(), "TB_ARGS="+base64.StdEncoding.EncodeToString(argJSON))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := cleanPSError(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return bytes.TrimSpace(stdout.Bytes()), nil
}

// cleanPSError drops the CLIXML envelope and position info PowerShell adds
// to error output.
func cleanPSError(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "#< CLIXML") {
		// Keep the text of <S S="Error"> elements.
		var parts []string
		for _, seg := range strings.Split(s, "<S S=\"Error\">")[1:] {
			if i := strings.Index(seg, "</S>"); i >= 0 {
				parts = append(parts, strings.ReplaceAll(seg[:i], "_x000D__x000A_", "\n"))
			}
		}
		s = strings.TrimSpace(strings.Join(parts, ""))
	}
	if len(s) > 1000 {
		s = s[:1000] + "..."
	}
	return s
}
