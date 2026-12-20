// fuseji masks a file in credential-input/ and writes the result to credential-output/.
//
// Usage:
//
//	MASK_KEY=<secret value> fuseji -in credential-input/x.log -out credential-output/x.masked.log [-map credential-output/x.map.tsv] \
//	  -internal-domains corp.example.com [-known-values credential-input/known.csv]
//
// The output is treated as confidential until it has been verified, so inputs and outputs are
// restricted to the confidential directories.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	masking "github.com/ingktds/fuseji"
)

const (
	inputDirectory  = "credential-input"
	outputDirectory = "credential-output"
	keyEnvironment  = "MASK_KEY"
	usage           = "usage: fuseji -in <input> -out <output> [-map <mapping>] -internal-domains <domain,domain> [-known-values <list>]"
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot get the current directory: %v\n", err)
		os.Exit(1)
	}
	if err := run(os.Args[1:], os.Getenv, root); err != nil {
		fmt.Fprintf(os.Stderr, "fuseji: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	input   string
	output  string
	mapping string
	known   string
	domains []string
}

func run(args []string, getenv func(string) string, root string) error {
	opts, err := parseOptions(args, root)
	if err != nil {
		return err
	}

	masker, err := masking.NewMasker([]byte(getenv(keyEnvironment)))
	if err != nil {
		return err
	}

	masker.SetInternalDomains(opts.domains)
	if opts.known != "" {
		if err := addKnownValues(masker, opts.known); err != nil {
			return err
		}
	}

	text, err := readText(opts.input, "input file")
	if err != nil {
		return err
	}
	masked, err := masker.Mask(text)
	if err != nil {
		return fmt.Errorf("masking failed, so no output was written: %w", err)
	}

	files := []outputFile{{opts.output, masked}}
	if opts.mapping != "" {
		files = append(files, outputFile{opts.mapping, formatMapping(masker.Mapping())})
	}
	return writeFiles(files)
}

// readText reads a UTF-8 text file.
func readText(path, description string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read %s %s; check the path and permissions: %w", description, path, err)
	}
	// Data containing NUL is assumed to be UTF-16 or binary.
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", fmt.Errorf("%s %s is not encoded in UTF-8; convert it to UTF-8 first", description, path)
	}
	return string(data), nil
}

// addKnownValues loads a list with one "kind,value" per line. Errors never include the value.
func addKnownValues(masker *masking.Masker, path string) error {
	text, err := readText(path, "known-values list")
	if err != nil {
		return err
	}
	for i, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		kind, value, found := strings.Cut(line, ",")
		if !found {
			return fmt.Errorf("line %d of the known-values list is not in the form \"kind,value\"", i+1)
		}
		if err := masker.AddKnownValue(strings.TrimSpace(kind), strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("cannot read line %d of the known-values list: %w", i+1, err)
		}
	}
	return nil
}

func parseOptions(args []string, root string) (options, error) {
	var in, out, mapping, domains, known string
	flags := flag.NewFlagSet("fuseji", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&in, "in", "", "file to mask (under credential-input/)")
	flags.StringVar(&out, "out", "", "where to write the masked result (under credential-output/)")
	flags.StringVar(&mapping, "map", "", "where to write the pseudonym mapping (under credential-output/; optional)")
	flags.StringVar(&domains, "internal-domains", "", "internal domains (comma-separated)")
	flags.StringVar(&known, "known-values", "", "list of known values (under credential-input/; optional)")
	if err := flags.Parse(args); err != nil {
		return options{}, fmt.Errorf("cannot parse the options (%w); %s", err, usage)
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected arguments; do not put spaces in comma-separated values; %s", usage)
	}
	if in == "" {
		return options{}, fmt.Errorf("-in is not set; specify an input file under %s/; %s", inputDirectory, usage)
	}
	if out == "" {
		return options{}, fmt.Errorf("-out is not set; specify an output path under %s/; %s", outputDirectory, usage)
	}

	opts := options{domains: parseDomains(domains)}
	if len(opts.domains) == 0 {
		return options{}, fmt.Errorf("no internal domains are set; specify them, comma-separated, with -internal-domains (example: -internal-domains corp.example.com)")
	}
	var err error
	if opts.input, err = resolveUnder(root, inputDirectory, in, "-in"); err != nil {
		return options{}, err
	}
	if opts.output, err = resolveUnder(root, outputDirectory, out, "-out"); err != nil {
		return options{}, err
	}
	if mapping != "" {
		if opts.mapping, err = resolveUnder(root, outputDirectory, mapping, "-map"); err != nil {
			return options{}, err
		}
		if sameLocation(opts.mapping, opts.output) {
			return options{}, fmt.Errorf("-out and -map must be different files")
		}
	}
	if known != "" {
		if opts.known, err = resolveUnder(root, inputDirectory, known, "-known-values"); err != nil {
			return options{}, err
		}
	}
	return opts, nil
}

func parseDomains(list string) []string {
	var domains []string
	for _, domain := range strings.Split(list, ",") {
		domain = strings.Trim(strings.TrimPrefix(strings.TrimSpace(domain), "*"), ".")
		if domain != "" {
			domains = append(domains, domain)
		}
	}
	return domains
}

// maxLinks limits how many symbolic links one path may pass through, so that loops end.
const maxLinks = 255

// resolveUnder returns the actual location of path, with every symbolic link followed, and checks
// that it is under root/directory. Callers must use the returned location, not path, so that the
// file they open is the one that was checked.
func resolveUnder(root, directory, path, option string) (string, error) {
	// Links above the directory do not matter, so both sides are compared with links followed.
	root, err := followLinks(root)
	if err != nil {
		return "", fmt.Errorf("%s: cannot resolve the current directory: %w", option, err)
	}
	base := filepath.Join(root, directory)
	info, err := os.Lstat(base)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s: cannot check %s/: %w", option, directory, err)
	}
	if err == nil {
		_, isLink, err := readLink(base, info)
		if err != nil {
			return "", fmt.Errorf("%s: cannot check %s/: %w", option, directory, err)
		}
		if isLink {
			return "", fmt.Errorf("%s: %s/ is a symbolic link or junction; to prevent leaks of confidential data, make it a real directory", option, directory)
		}
	}

	full := path
	if !filepath.IsAbs(full) {
		// filepath.Join would remove ".." before the links in front of it are followed.
		full = root + string(filepath.Separator) + full
	}
	actual, err := followLinks(full)
	if err != nil {
		return "", fmt.Errorf("%s: cannot resolve %s: %w", option, path, err)
	}
	if !isUnder(actual, base) {
		return "", fmt.Errorf("%s: %s is outside %s/ (after following any symbolic links); to prevent leaks of confidential data, specify a path under %s/", option, path, directory, directory)
	}
	return actual, nil
}

// isUnder reports whether path is below directory. Both must have their links followed already.
// Directories are compared by identity as well as by name, because one directory can be spelled in
// several ways (letter case on macOS and Windows, short names on Windows).
func isUnder(path, directory string) bool {
	if strings.HasPrefix(path, directory+string(filepath.Separator)) {
		return true
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		if sameDirectory(parent, directory) {
			return true
		}
		if parent == filepath.Dir(parent) {
			return false
		}
	}
}

// sameLocation reports whether two paths, which may not exist yet, name the same file.
func sameLocation(a, b string) bool {
	return a == b || filepath.Base(a) == filepath.Base(b) && sameDirectory(filepath.Dir(a), filepath.Dir(b))
}

func sameDirectory(a, b string) bool {
	infoA, errA := os.Lstat(a)
	infoB, errB := os.Lstat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// readLink returns the target of path if it is a symbolic link or a Windows directory junction.
func readLink(path string, info fs.FileInfo) (target string, isLink bool, err error) {
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err = os.Readlink(path)
		return target, err == nil, err
	}
	// Go reports junctions as irregular files, along with entries that lead nowhere else, such as
	// cloud storage placeholders. Readlink says that the latter do not exist.
	if runtime.GOOS == "windows" && info.Mode()&fs.ModeIrregular != 0 {
		target, err = os.Readlink(path)
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return target, err == nil, err
	}
	return "", false, nil
}

// followLinks returns the location an absolute path leads to. Unlike filepath.EvalSymlinks, it
// accepts components that do not exist yet, including the target of a dangling link.
func followLinks(path string) (string, error) {
	volume := filepath.VolumeName(path)
	current := volume + string(filepath.Separator)
	rest := strings.Split(filepath.ToSlash(path[len(volume):]), "/")
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, name)
		info, err := os.Lstat(next)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if err != nil {
			current = next
			continue
		}
		target, isLink, err := readLink(next, info)
		if err != nil {
			return "", err
		}
		if !isLink {
			current = next
			continue
		}
		if links++; links > maxLinks {
			return "", errors.New("too many symbolic links")
		}
		volume := filepath.VolumeName(target)
		switch {
		case filepath.IsAbs(target):
			current = volume + string(filepath.Separator)
		case volume != "":
			// "C:name" depends on the current directory of that drive.
			return "", errors.New("a symbolic link has a target relative to a drive")
		case target != "" && os.IsPathSeparator(target[0]):
			// On Windows, a target without a drive starts from the root of the link's drive.
			current = filepath.VolumeName(current) + string(filepath.Separator)
		}
		// Any other target starts from the directory that holds the link.
		rest = append(strings.Split(filepath.ToSlash(target[len(volume):]), "/"), rest...)
	}
	return current, nil
}

func formatMapping(entries []masking.MappingEntry) string {
	var builder strings.Builder
	for _, entry := range entries {
		builder.WriteString(entry.Original + "\t" + entry.Token + "\n")
	}
	return builder.String()
}

type outputFile struct {
	path    string
	content string
}

// writeFiles puts the files in place only if all of them could be written.
func writeFiles(files []outputFile) (err error) {
	var temporary, placed []string
	defer func() {
		for _, path := range temporary {
			_ = os.Remove(path) // Already gone once renamed.
		}
		if err != nil {
			for _, path := range placed {
				_ = os.Remove(path)
			}
		}
	}()
	fail := func(path string, cause error) error {
		return fmt.Errorf("cannot write file %s; check that the directory exists and its permissions: %w", path, cause)
	}
	for _, file := range files {
		// CreateTemp creates the file with mode 0600.
		handle, err := os.CreateTemp(filepath.Dir(file.path), ".fuseji-*")
		if err != nil {
			return fail(file.path, err)
		}
		temporary = append(temporary, handle.Name())
		_, writeErr := handle.WriteString(file.content)
		if err := errors.Join(writeErr, handle.Close()); err != nil {
			return fail(file.path, err)
		}
	}
	for i, file := range files {
		if err := os.Rename(temporary[i], file.path); err != nil {
			return fail(file.path, err)
		}
		placed = append(placed, file.path)
	}
	return nil
}
