package filesrw

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// EditBlock is one exact search/replace operation. Old and New are byte-preserving
// strings; New may be empty to delete Old.
type EditBlock struct {
	Old string
	New string
	// NewLineCount distinguishes one blank replacement line from no replacement
	// lines. Both forms can have New == "".
	NewLineCount int
}

// EditBlockFailure describes one block that did not match exactly once.
type EditBlockFailure struct {
	Block       int
	Reason      string
	ClosestLine int
	ClosestText string
	Hint        string
}

// EditBlocksError reports every failed block without applying any of them.
type EditBlocksError struct {
	Path     string
	Failures []EditBlockFailure
}

func (e *EditBlocksError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "edit blocks failed for %s", e.Path)
	for _, failure := range e.Failures {
		fmt.Fprintf(&b, "\nblock %d: %s; closest line ", failure.Block, failure.Reason)
		if failure.ClosestLine == 0 {
			b.WriteString("none (file is empty)")
		} else {
			fmt.Fprintf(&b, "%d: %q", failure.ClosestLine, failure.ClosestText)
		}
	}
	return b.String()
}

// Diagnostics returns non-fatal escape hints for CLI stderr output.
func (e *EditBlocksError) Diagnostics() []string {
	var diagnostics []string
	for _, failure := range e.Failures {
		if failure.Hint != "" {
			diagnostics = append(diagnostics, fmt.Sprintf("block %d hint: %s; no change was made", failure.Block, failure.Hint))
		}
	}
	return diagnostics
}

// EditNotFoundError preserves the original single-edit error while allowing the
// CLI to print an escape interpretation hint separately.
type EditNotFoundError struct {
	Path string
	hint string
}

func (e *EditNotFoundError) Error() string {
	return fmt.Sprintf("old string not found in %s", e.Path)
}

func (e *EditNotFoundError) Diagnostics() []string {
	if e.hint == "" {
		return nil
	}
	return []string{e.hint + "; no change was made"}
}

// EditBlocksResult summarizes an applied or dry-run set of blocks.
type EditBlocksResult struct {
	Blocks       int
	LinesAdded   int
	LinesRemoved int
	Diff         string
}

type editInputLine struct {
	raw  string
	text string
}

func splitEditInputLines(input string) []editInputLine {
	var lines []editInputLine
	for len(input) > 0 {
		index := strings.IndexByte(input, '\n')
		if index < 0 {
			lines = append(lines, editInputLine{raw: input, text: input})
			break
		}
		raw := input[:index+1]
		text := input[:index]
		if strings.HasSuffix(text, "\r") {
			text = text[:len(text)-1]
		}
		lines = append(lines, editInputLine{raw: raw, text: text})
		input = input[index+1:]
	}
	return lines
}

func trimEditLineEnding(raw string) string {
	if strings.HasSuffix(raw, "\n") {
		raw = raw[:len(raw)-1]
		if strings.HasSuffix(raw, "\r") {
			raw = raw[:len(raw)-1]
		}
	} else if strings.HasSuffix(raw, "\r") {
		raw = raw[:len(raw)-1]
	}
	return raw
}

func joinEditContent(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	raw := append([]string(nil), lines...)
	raw[len(raw)-1] = trimEditLineEnding(raw[len(raw)-1])
	return strings.Join(raw, "")
}

func editMarkers(marker string) (string, string, string) {
	if marker == "" {
		return "<<<<<<< SEARCH", "=======", ">>>>>>> REPLACE"
	}
	return marker + " SEARCH", marker, marker + " REPLACE"
}

// ParseEditBlocks parses plain-text search/replace blocks. Marker lines must be
// alone on a line. The line ending immediately before a marker is structural;
// use a blank content line when the edited text itself needs a trailing newline.
func ParseEditBlocks(input, marker string) ([]EditBlock, error) {
	if strings.ContainsAny(marker, "\r\n") {
		return nil, fmt.Errorf("custom marker must not contain a line break")
	}
	searchMarker, separatorMarker, replaceMarker := editMarkers(marker)
	lines := splitEditInputLines(input)
	state := 0 // 0 outside, 1 old text, 2 new text
	blockNumber := 0
	var blocks []EditBlock
	var oldLines, newLines []string
	for index, line := range lines {
		lineNumber := index + 1
		switch {
		case state == 0 && line.text == searchMarker:
			state = 1
			blockNumber = len(blocks) + 1
			oldLines, newLines = nil, nil
			continue
		case state == 1 && line.text == separatorMarker:
			state = 2
			continue
		case state == 2 && line.text == replaceMarker:
			oldText := joinEditContent(oldLines)
			newText := joinEditContent(newLines)
			if oldText == "" {
				return nil, fmt.Errorf("block %d: SEARCH text must not be empty", blockNumber)
			}
			blocks = append(blocks, EditBlock{Old: oldText, New: newText, NewLineCount: len(newLines)})
			state = 0
			continue
		case line.text == searchMarker || line.text == separatorMarker || line.text == replaceMarker:
			return nil, fmt.Errorf("line %d: unexpected or misplaced edit marker", lineNumber)
		}
		if state == 0 {
			if strings.TrimSpace(line.text) == "" {
				continue
			}
			return nil, fmt.Errorf("line %d: unexpected text outside edit blocks", lineNumber)
		}
		if state == 1 {
			oldLines = append(oldLines, line.raw)
		} else {
			newLines = append(newLines, line.raw)
		}
	}
	if state == 1 {
		return nil, fmt.Errorf("block %d: missing separator marker", blockNumber)
	}
	if state == 2 {
		return nil, fmt.Errorf("block %d: missing replace marker", blockNumber)
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no edit blocks provided")
	}
	return blocks, nil
}

// wholeLineDeletion finds a deletion that covers complete lines. It returns the
// range to remove, including the following line break when appropriate.
func wholeLineDeletion(content, old string) (int, int, bool) {
	if old == "" {
		return 0, 0, false
	}
	start := strings.Index(content, old)
	if start < 0 {
		return 0, 0, false
	}
	startsWithBreak := strings.HasPrefix(old, "\n") || strings.HasPrefix(old, "\r\n")
	if !startsWithBreak && start > 0 && content[start-1] != '\n' {
		return 0, 0, false
	}
	end := start + len(old)
	if strings.HasSuffix(old, "\n") || end == len(content) {
		return start, end, true
	}
	if end < len(content) && content[end] == '\n' {
		if startsWithBreak {
			return start, end, true
		}
		return start, end + 1, true
	}
	if end+1 < len(content) && content[end] == '\r' && content[end+1] == '\n' {
		if startsWithBreak {
			return start, end, true
		}
		return start, end + 2, true
	}
	return 0, 0, false
}

// ApplyEditBlocks validates every block against an in-memory sequential result,
// then performs one atomic write. A failed block leaves the simulated content
// unchanged so later blocks can still be diagnosed.
func ApplyEditBlocks(acc *Access, path, cwd string, blocks []EditBlock, dryRun bool) (EditBlocksResult, error) {
	if len(blocks) == 0 {
		return EditBlocksResult{}, fmt.Errorf("no edit blocks provided")
	}
	for index, block := range blocks {
		if block.Old == "" {
			return EditBlocksResult{}, fmt.Errorf("block %d: SEARCH text must not be empty", index+1)
		}
	}

	f, canonPath, err := acc.OpenFile(path, cwd, true, os.O_RDONLY, 0)
	if err != nil {
		return EditBlocksResult{}, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return EditBlocksResult{}, fmt.Errorf("failed to stat %s: %w", canonPath, err)
	}
	data, readErr := io.ReadAll(f)
	closeErr := f.Close()
	if readErr != nil {
		return EditBlocksResult{}, fmt.Errorf("failed to read %s: %w", canonPath, readErr)
	}
	if closeErr != nil {
		return EditBlocksResult{}, fmt.Errorf("failed to close %s: %w", canonPath, closeErr)
	}
	if isBinary(data) {
		return EditBlocksResult{}, fmt.Errorf("%s looks like a binary file - refusing to edit it as text", canonPath)
	}

	original := string(data)
	simulated := original
	failures := make([]EditBlockFailure, 0)
	for index, block := range blocks {
		count := strings.Count(simulated, block.Old)
		if count != 1 {
			reason := "old text not found"
			if count > 1 {
				reason = fmt.Sprintf("old text appears %d times; expected exactly once", count)
			}
			line, text := closestEditLine(original, block.Old, count)
			failures = append(failures, EditBlockFailure{
				Block:       index + 1,
				Reason:      reason,
				ClosestLine: line,
				ClosestText: text,
				Hint:        editEscapeHint(block.Old, original),
			})
			continue
		}
		if block.New == "" && block.NewLineCount == 0 {
			if start, end, ok := wholeLineDeletion(simulated, block.Old); ok {
				simulated = simulated[:start] + simulated[end:]
				continue
			}
		}
		simulated = strings.Replace(simulated, block.Old, block.New, 1)
	}
	if len(failures) != 0 {
		return EditBlocksResult{}, &EditBlocksError{Path: canonPath, Failures: failures}
	}

	added, removed := 0, 0
	diff := ""
	fallback := editDiffNeedsFallback(original, simulated)
	if fallback {
		added, removed = countEditBlockLines(blocks)
	}
	if dryRun {
		var diffAdded, diffRemoved int
		diff, diffAdded, diffRemoved = makeEditDiff(original, simulated)
		if !fallback {
			added, removed = diffAdded, diffRemoved
		}
	} else if !fallback {
		added, removed = countEditChanges(original, simulated)
	}
	result := EditBlocksResult{Blocks: len(blocks), LinesAdded: added, LinesRemoved: removed, Diff: diff}
	if dryRun || simulated == original {
		return result, nil
	}
	if err := writeFileReader(acc, path, cwd, strings.NewReader(simulated), info.Mode()); err != nil {
		return result, err
	}
	return result, nil
}

func editLineAt(content string, index int) (int, string) {
	if index < 0 || index >= len(content) {
		return 0, ""
	}
	line := strings.Count(content[:index], "\n") + 1
	start := strings.LastIndex(content[:index], "\n") + 1
	end := strings.IndexByte(content[index:], '\n')
	if end < 0 {
		end = len(content)
	} else {
		end += index
	}
	return line, strings.TrimSuffix(content[start:end], "\r")
}

func closestEditLine(content, old string, count int) (int, string) {
	if count > 0 {
		if index := strings.Index(content, old); index >= 0 {
			return editLineAt(content, index)
		}
	}
	decoded, kinds := interpretEditEscapes(old)
	if len(kinds) != 0 && decoded != old && strings.Contains(content, decoded) {
		return editLineAt(content, strings.Index(content, decoded))
	}
	for _, base := range []string{old, decoded} {
		crlf := replaceBareLFWithCRLF(base)
		if crlf != base && strings.Contains(content, crlf) {
			return editLineAt(content, strings.Index(content, crlf))
		}
	}
	return closestSimilarEditLine(content, old)
}

func closestSimilarEditLine(content, old string) (int, string) {
	lines := splitEditInputLines(content)
	if len(lines) == 0 {
		return 0, ""
	}
	old = strings.Split(old, "\n")[0]
	old = strings.TrimSuffix(old, "\r")
	bestIndex, bestScore := 0, -1
	bestText := ""
	for index, line := range lines {
		text := trimEditLineEnding(line.raw)
		score := editSimilarity(old, text)
		if index == 0 || score > bestScore {
			bestIndex, bestScore, bestText = index, score, text
		}
	}
	return bestIndex + 1, bestText
}

func editSimilarity(a, b string) int {
	ar, br := []rune(a), []rune(b)
	if len(ar) > 128 {
		ar = ar[:128]
	}
	if len(br) > 128 {
		br = br[:128]
	}
	previous := make([]int, len(br)+1)
	for j := range previous {
		previous[j] = j
	}
	for i, ra := range ar {
		current := make([]int, len(br)+1)
		current[0] = i + 1
		for j, rb := range br {
			cost := 0
			if ra != rb {
				cost = 1
			}
			deletion := previous[j+1] + 1
			insertion := current[j] + 1
			substitution := previous[j] + cost
			current[j+1] = min(deletion, insertion, substitution)
		}
		previous = current
	}
	return -previous[len(br)]
}

func interpretEditEscapes(old string) (string, []string) {
	var b strings.Builder
	var kinds []string
	seen := make(map[string]bool)
	addKind := func(kind string) {
		if !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
		}
	}
	for index := 0; index < len(old); index++ {
		if old[index] == 92 && index+1 < len(old) {
			switch old[index+1] {
			case 'n':
				b.WriteByte(10)
				addKind(`\n as a newline`)
				index++
				continue
			case 't':
				b.WriteByte(9)
				addKind(`\t as a tab`)
				index++
				continue
			case 92:
				b.WriteByte(92)
				addKind(`\\ as a single backslash`)
				index++
				continue
			}
		}
		b.WriteByte(old[index])
	}
	return b.String(), kinds
}

func replaceBareLFWithCRLF(text string) string {
	var b strings.Builder
	for index := 0; index < len(text); index++ {
		if text[index] == '\n' && (index == 0 || text[index-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(text[index])
	}
	return b.String()
}

func editEscapeHint(old, content string) string {
	decoded, kinds := interpretEditEscapes(old)
	reasons := make([]string, 0, len(kinds)+1)
	seen := make(map[string]bool)
	addReason := func(reason string) {
		if !seen[reason] {
			seen[reason] = true
			reasons = append(reasons, reason)
		}
	}
	if len(kinds) != 0 && decoded != old && strings.Contains(content, decoded) {
		for _, kind := range kinds {
			addReason(kind)
		}
	}
	for _, base := range []string{old, decoded} {
		crlf := replaceBareLFWithCRLF(base)
		if crlf != base && strings.Contains(content, crlf) {
			if base == decoded {
				for _, kind := range kinds {
					addReason(kind)
				}
			}
			addReason("CRLF line breaks")
		}
	}
	if len(reasons) == 0 {
		return ""
	}
	return "old text not found; interpreting " + strings.Join(reasons, " and ") + " would match"
}

func editRawLines(input string) []string {
	inputLines := splitEditInputLines(input)
	lines := make([]string, len(inputLines))
	for i := range inputLines {
		lines[i] = inputLines[i].raw
	}
	return lines
}

func countEditChanges(before, after string) (int, int) {
	if before == after {
		return 0, 0
	}
	operations := editDiffOperations(editRawLines(before), editRawLines(after))
	added, removed := 0, 0
	for _, operation := range operations {
		switch operation.kind {
		case '+':
			added++
		case '-':
			removed++
		}
	}
	return added, removed
}

type editDiffOperation struct {
	kind byte
	raw  string
}

// editDiffParts removes equal lines at both ends before applying the size guard.
func editDiffParts(beforeLines, afterLines []string) (beforeMiddle, afterMiddle, prefix, suffix []string) {
	prefixCount := 0
	for prefixCount < len(beforeLines) && prefixCount < len(afterLines) && beforeLines[prefixCount] == afterLines[prefixCount] {
		prefixCount++
	}
	suffixCount := 0
	maxSuffix := min(len(beforeLines), len(afterLines)) - prefixCount
	for suffixCount < maxSuffix && beforeLines[len(beforeLines)-1-suffixCount] == afterLines[len(afterLines)-1-suffixCount] {
		suffixCount++
	}
	beforeMiddle = beforeLines[prefixCount : len(beforeLines)-suffixCount]
	afterMiddle = afterLines[prefixCount : len(afterLines)-suffixCount]
	prefix = beforeLines[:prefixCount]
	suffix = beforeLines[len(beforeLines)-suffixCount:]
	return beforeMiddle, afterMiddle, prefix, suffix
}

func editDiffNeedsFallback(before, after string) bool {
	beforeMiddle, afterMiddle, _, _ := editDiffParts(editRawLines(before), editRawLines(after))
	return len(beforeMiddle) > 2000 || len(afterMiddle) > 2000 || len(beforeMiddle)*len(afterMiddle) > 1000000
}

func countEditBlockLines(blocks []EditBlock) (int, int) {
	added, removed := 0, 0
	for _, block := range blocks {
		removed += len(splitEditInputLines(block.Old))
		if block.NewLineCount > 0 {
			added += block.NewLineCount
		} else if block.New != "" {
			added += len(splitEditInputLines(block.New))
		}
	}
	return added, removed
}

func editDiffOperations(beforeLines, afterLines []string) []editDiffOperation {
	beforeMiddle, afterMiddle, prefix, suffix := editDiffParts(beforeLines, afterLines)
	operations := make([]editDiffOperation, 0, len(beforeLines)+len(afterLines))
	for _, line := range prefix {
		operations = append(operations, editDiffOperation{kind: ' ', raw: line})
	}
	if len(beforeMiddle) > 2000 || len(afterMiddle) > 2000 || len(beforeMiddle)*len(afterMiddle) > 1000000 {
		for _, line := range beforeMiddle {
			operations = append(operations, editDiffOperation{kind: '-', raw: line})
		}
		for _, line := range afterMiddle {
			operations = append(operations, editDiffOperation{kind: '+', raw: line})
		}
	} else {
		n, m := len(beforeMiddle), len(afterMiddle)
		lcs := make([][]int, n+1)
		for i := range lcs {
			lcs[i] = make([]int, m+1)
		}
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if beforeMiddle[i] == afterMiddle[j] {
					lcs[i][j] = lcs[i+1][j+1] + 1
				} else {
					lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
				}
			}
		}
		for i, j := 0, 0; i < n || j < m; {
			switch {
			case i < n && j < m && beforeMiddle[i] == afterMiddle[j]:
				operations = append(operations, editDiffOperation{kind: ' ', raw: beforeMiddle[i]})
				i++
				j++
			case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
				operations = append(operations, editDiffOperation{kind: '+', raw: afterMiddle[j]})
				j++
			default:
				operations = append(operations, editDiffOperation{kind: '-', raw: beforeMiddle[i]})
				i++
			}
		}
	}
	for _, line := range suffix {
		operations = append(operations, editDiffOperation{kind: ' ', raw: line})
	}
	return operations
}

// editDiffHunks returns inclusive operation ranges with three context lines.
func editDiffHunks(operations []editDiffOperation) [][2]int {
	changes := make([]int, 0)
	for index, operation := range operations {
		if operation.kind != ' ' {
			changes = append(changes, index)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	type cluster struct{ first, last int }
	clusters := make([]cluster, 0, len(changes))
	first, last := changes[0], changes[0]
	for _, change := range changes[1:] {
		context := 0
		for index := last + 1; index < change; index++ {
			if operations[index].kind == ' ' {
				context++
			}
		}
		if context > 6 {
			clusters = append(clusters, cluster{first: first, last: last})
			first = change
		}
		last = change
	}
	clusters = append(clusters, cluster{first: first, last: last})

	hunks := make([][2]int, 0, len(clusters))
	for _, cluster := range clusters {
		start := max(0, cluster.first-3)
		end := min(len(operations)-1, cluster.last+3)
		if len(hunks) > 0 && start <= hunks[len(hunks)-1][1]+1 {
			hunks[len(hunks)-1][1] = end
			continue
		}
		hunks = append(hunks, [2]int{start, end})
	}
	return hunks
}

func editHunkNumbers(operations []editDiffOperation, start, end int) (int, int, int, int) {
	oldStart, newStart := 1, 1
	for index := 0; index < start; index++ {
		if operations[index].kind != '+' {
			oldStart++
		}
		if operations[index].kind != '-' {
			newStart++
		}
	}
	oldCount, newCount := 0, 0
	for index := start; index <= end; index++ {
		if operations[index].kind != '+' {
			oldCount++
		}
		if operations[index].kind != '-' {
			newCount++
		}
	}
	if oldCount == 0 {
		oldStart--
	}
	if newCount == 0 {
		newStart--
	}
	return oldStart, oldCount, newStart, newCount
}

func writeEditDiffOperation(b *strings.Builder, operation editDiffOperation) {
	b.WriteByte(operation.kind)
	b.WriteString(trimEditLineEnding(operation.raw))
	b.WriteByte(10)
	if !strings.HasSuffix(operation.raw, "\n") {
		b.WriteString(`\ No newline at end of file`)
		b.WriteByte(10)
	}
}

func makeEditDiff(before, after string) (string, int, int) {
	if before == after {
		return "no changes\n", 0, 0
	}
	operations := editDiffOperations(editRawLines(before), editRawLines(after))
	hunks := editDiffHunks(operations)
	var b strings.Builder
	b.WriteString("--- before")
	b.WriteByte(10)
	b.WriteString("+++ after")
	b.WriteByte(10)
	added, removed := 0, 0
	for _, operation := range operations {
		switch operation.kind {
		case '+':
			added++
		case '-':
			removed++
		}
	}
	for _, hunk := range hunks {
		oldStart, oldCount, newStart, newCount := editHunkNumbers(operations, hunk[0], hunk[1])
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@", oldStart, oldCount, newStart, newCount)
		b.WriteByte(10)
		for index := hunk[0]; index <= hunk[1]; index++ {
			writeEditDiffOperation(&b, operations[index])
		}
	}
	return b.String(), added, removed
}
