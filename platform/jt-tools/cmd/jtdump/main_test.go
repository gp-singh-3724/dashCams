package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cleanHeartbeat is a well-formed 2013 heartbeat frame, built by hand so this
// test needs nothing but the command under test.
var cleanHeartbeat = []byte{
	0x7E,
	0x00, 0x02, // message id
	0x00, 0x00, // properties: empty body, 2013 layout
	0x01, 0x23, 0x45, 0x67, 0x89, 0x01, // terminal id, BCD
	0x00, 0x03, // serial
	0x89, // checksum: the XOR of every byte above
	0x7E,
}

// badChecksum is the same frame with its check byte corrupted.
func badChecksum() []byte {
	out := append([]byte(nil), cleanHeartbeat...)
	out[len(out)-2] ^= 0x01
	return out
}

func TestRunDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		args     []string
		stdin    []byte
		wantExit int
		wantOut  []string
	}{
		{
			name:     "hex tree",
			args:     []string{cmdDecode, "-hex", hex.EncodeToString(cleanHeartbeat)},
			wantExit: exitClean,
			wantOut:  []string{"0x0002 terminal heartbeat", "checksum   declared 0x89", "OK"},
		},
		{
			name:     "hex json",
			args:     []string{cmdDecode, "-hex", hex.EncodeToString(cleanHeartbeat), "-format", "json"},
			wantExit: exitClean,
			wantOut:  []string{`"schema": "jtdump/v1"`, `"msgID": "0x0002"`},
		},
		{
			name:     "hex dump format",
			args:     []string{cmdDecode, "-hex", hex.EncodeToString(cleanHeartbeat), "-format", "hex"},
			wantExit: exitClean,
			wantOut:  []string{"unescaped frame", "legend"},
		},
		{
			name:     "stdin",
			args:     []string{cmdDecode, "-stdin"},
			stdin:    cleanHeartbeat,
			wantExit: exitClean,
			wantOut:  []string{"terminal heartbeat"},
		},
		{
			name:     "bad checksum exits with findings",
			args:     []string{cmdDecode, "-hex", hex.EncodeToString(badChecksum())},
			wantExit: exitFindings,
			wantOut:  []string{"BAD", "frame:bad_checksum"},
		},
		{
			name:     "summary text",
			args:     []string{cmdSummary, "-stdin"},
			stdin:    cleanHeartbeat,
			wantExit: exitClean,
			wantOut:  []string{"checksum failures  0", "terminals (1 distinct)"},
		},
		{
			name:     "summary json",
			args:     []string{cmdSummary, "-stdin", "-format", "json"},
			stdin:    cleanHeartbeat,
			wantExit: exitClean,
			wantOut:  []string{`"frames": 1`},
		},
		{
			name:     "stream tolerates leading garbage",
			args:     []string{cmdStream, "-stdin"},
			stdin:    append([]byte{0x11, 0x22}, cleanHeartbeat...),
			wantExit: exitClean,
			wantOut:  []string{"stream:skipped_bytes", "frame 1 at offset 0x0002"},
		},
		{name: "no input", args: []string{cmdDecode}, wantExit: exitUsage},
		{name: "unknown format", args: []string{cmdDecode, "-hex", "7e007e", "-format", "yaml"}, wantExit: exitUsage},
		{name: "unknown summary format", args: []string{cmdSummary, "-stdin", "-format", "yaml"}, wantExit: exitUsage},
		{name: "bad hex", args: []string{cmdDecode, "-hex", "zz"}, wantExit: exitUsage},
		{name: "missing profile", args: []string{cmdDecode, "-hex", "7e00027e", "-profile", "absent.yaml"}, wantExit: exitUsage},
		{name: "unknown command", args: []string{"frobnicate"}, wantExit: exitUsage},
		{name: "no arguments", args: nil, wantExit: exitUsage},
		{name: "help", args: []string{cmdHelp}, wantExit: exitClean, wantOut: []string{"packet inspector"}},
		{name: "bad flag", args: []string{cmdStream, "-nope"}, wantExit: exitUsage},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			got := run(tt.args, bytes.NewReader(tt.stdin), &stdout, &stderr)
			if got != tt.wantExit {
				t.Errorf("exit = %d, want %d (stderr: %s)", got, tt.wantExit, stderr.String())
			}
			for _, want := range tt.wantOut {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout missing %q:\n%s", want, stdout.String())
				}
			}
		})
	}
}

func TestRunDecodeFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "capture.bin")
	if err := os.WriteFile(path, cleanHeartbeat, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if got := run([]string{cmdStream, "-file", path}, nil, &stdout, &stderr); got != exitClean {
		t.Fatalf("exit = %d, want %d (stderr: %s)", got, exitClean, stderr.String())
	}
	if !strings.Contains(stdout.String(), "terminal heartbeat") {
		t.Errorf("stdout = %s", stdout.String())
	}
}
