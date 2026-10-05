// Command jtdump is the JT/T 808 packet inspector.
//
// It is the first tool the platform team builds, because the program plan says
// to "run the 72-hour packet-capture audit on every candidate sample. You will
// learn more about their protocol deviations in one week of this than from any
// specification." jtdump is what turns those captured bytes into an argument:
// every field with its offset and raw bytes, every checksum verified, every
// deviation counted.
//
// Usage:
//
//	jtdump decode  -hex 7E0200... [-profile p.yaml] [-format tree|json|hex]
//	jtdump decode  -file frame.bin
//	jtdump decode  -stdin
//	jtdump stream  -file capture.bin [-format tree|json|hex]
//	jtdump summary -file capture.bin [-format text|json]
//
// The exit status is 0 when every frame decoded cleanly, 1 when any frame
// failed its checksum or failed to decode, and 2 when the invocation itself was
// wrong. CI gates a capture on the difference.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/dashcams/platform/jt-protocol/profile"

	"github.com/dashcams/platform/jt-tools/internal/dump"
)

// Subcommand names and the source label for hex input, named because the
// linter counts every repetition and because a typo in one of them would be a
// silently unreachable subcommand.
const (
	cmdDecode  = "decode"
	cmdStream  = "stream"
	cmdSummary = "summary"
	cmdHelp    = "help"
	// formatText is the summary command's default, human-readable rendering.
	formatText = "text"
	// sourceHex is the source name reported for -hex input.
	sourceHex = "-hex"
)

// Exit statuses. They are the tool's contract with CI, so they are named.
const (
	// exitClean means every frame decoded with no checksum or decode failure.
	exitClean = 0
	// exitFindings means the capture decoded but something in it was wrong.
	exitFindings = 1
	// exitUsage means the invocation or the input could not be used at all.
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main with its environment injected, so the whole command is testable.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case cmdDecode:
		return runDecode(args[1:], stdin, stdout, stderr)
	case cmdStream:
		return runStream(args[1:], stdin, stdout, stderr)
	case cmdSummary:
		return runSummary(args[1:], stdin, stdout, stderr)
	case "-h", "--help", cmdHelp:
		usage(stdout)
		return exitClean
	default:
		fmt.Fprintf(stderr, "jtdump: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

// usage prints the command summary.
func usage(w io.Writer) {
	fmt.Fprint(w, `jtdump — JT/T 808 packet inspector

  jtdump decode  [-hex S | -file P | -stdin] [-profile P] [-format tree|json|hex]
      Decode one or more frames and print every field with its byte offset.

  jtdump stream  [-file P | -stdin] [-profile P] [-format tree|json|hex]
      Split a raw TCP capture into frames and decode each, reporting file
      offsets. Leading garbage, doubled delimiters and a truncated tail are
      tolerated and reported.

  jtdump summary [-file P | -stdin] [-profile P] [-format text|json]
      Aggregate a capture: frame counts per message id, checksum failures,
      unknown identifiers, unmapped TLVs, dialect deviations, distinct
      terminals and the device time span.

Exit status: 0 clean, 1 findings, 2 usage error.
`)
}

// inputFlags is the input selection shared by every subcommand.
type inputFlags struct {
	hex     string
	file    string
	stdin   bool
	profile string
	format  string
}

// bind registers the shared flags, including -hex only where it applies.
func (in *inputFlags) bind(fs *flag.FlagSet, withHex bool, defaultFormat string) {
	if withHex {
		fs.StringVar(&in.hex, "hex", "", "hex bytes; whitespace, 0x prefixes and separators are tolerated")
	}
	fs.StringVar(&in.file, "file", "", "read raw bytes from this file")
	fs.BoolVar(&in.stdin, "stdin", false, "read raw bytes from standard input")
	fs.StringVar(&in.profile, "profile", "", "device profile YAML; omitted means a permissive default")
	fs.StringVar(&in.format, "format", defaultFormat, "output format")
}

// read resolves the selected input to bytes and the name it is reported under.
func (in *inputFlags) read(stdin io.Reader) (source string, data []byte, err error) {
	switch {
	case in.hex != "":
		data, err = dump.ParseHex(in.hex)
		source = sourceHex
	case in.file != "":
		data, err = dump.ReadFile(in.file)
		source = in.file
	case in.stdin:
		data, err = dump.ReadAll(stdin)
		source = "stdin"
	default:
		return "", nil, fmt.Errorf("%w: give -hex, -file or -stdin", dump.ErrNoInput)
	}
	if err != nil {
		return source, nil, fmt.Errorf("reading %s: %w", source, err)
	}
	return source, data, nil
}

// decoder builds the decoder for the selected profile.
func (in *inputFlags) decoder() (*dump.Decoder, error) {
	var compiled *profile.Compiled
	if in.profile != "" {
		p, err := dump.LoadProfile(in.profile)
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", in.profile, err)
		}
		compiled = p
	}
	dec, err := dump.New(dump.Options{Profile: compiled})
	if err != nil {
		return nil, fmt.Errorf("building the decoder: %w", err)
	}
	return dec, nil
}

// runDecode implements the decode subcommand.
func runDecode(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdDecode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var in inputFlags
	in.bind(fs, true, string(dump.FormatTree))
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	return decodeAndRender(&in, stdin, stdout, stderr, false)
}

// runStream implements the stream subcommand.
func runStream(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdStream, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var in inputFlags
	in.bind(fs, false, string(dump.FormatTree))
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	return decodeAndRender(&in, stdin, stdout, stderr, true)
}

// decodeAndRender is the shared body of decode and stream.
func decodeAndRender(in *inputFlags, stdin io.Reader, stdout, stderr io.Writer, streamMode bool) int {
	format, err := dump.ParseFormat(in.format)
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}
	source, data, err := in.read(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}
	dec, err := in.decoder()
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}

	rep := dec.Single(source, data)
	if streamMode {
		rep = dec.Stream(source, data)
	}

	if err := render(stdout, rep, format); err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}
	return status(rep)
}

// render writes a report in the selected format.
func render(w io.Writer, rep *dump.Report, format dump.Format) error {
	var err error
	switch format {
	case dump.FormatTree:
		err = dump.WriteTree(w, rep)
	case dump.FormatJSON:
		err = dump.WriteJSON(w, rep)
	case dump.FormatHex:
		err = dump.WriteHex(w, rep)
	default:
		return fmt.Errorf("%w: %q", dump.ErrUnknownFormat, string(format))
	}
	if err != nil {
		return fmt.Errorf("rendering %s: %w", format, err)
	}
	return nil
}

// runSummary implements the summary subcommand.
func runSummary(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdSummary, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var in inputFlags
	in.bind(fs, false, formatText)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if in.format != formatText && in.format != string(dump.FormatJSON) {
		fmt.Fprintf(stderr, "jtdump: %v: %q, want text or json\n", dump.ErrUnknownFormat, in.format)
		return exitUsage
	}

	source, data, err := in.read(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}
	dec, err := in.decoder()
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}

	rep := dec.Stream(source, data)
	if in.format == string(dump.FormatJSON) {
		err = dump.WriteSummaryJSON(stdout, dump.Summarise(rep))
	} else {
		err = dump.WriteSummary(stdout, dump.Summarise(rep))
	}
	if err != nil {
		fmt.Fprintf(stderr, "jtdump: %v\n", err)
		return exitUsage
	}
	return status(rep)
}

// status maps a report to the process exit code.
//
// A capture full of unmapped TLVs is informative and exits clean; a capture
// with a bad checksum or an undecodable frame does not, because that is the
// condition CI is meant to catch.
func status(rep *dump.Report) int {
	if rep.Failed() {
		return exitFindings
	}
	return exitClean
}
