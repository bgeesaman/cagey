package yamlmini

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// NodeKind represents a parsed YAML value type.
type NodeKind int

const (
	KindNull NodeKind = iota
	KindScalar
	KindSeq
	KindMap
)

type Node struct {
	Kind   NodeKind
	Scalar string
	Quoted bool
	Seq    []*Node
	Map    map[string]*Node
	Keys   []string
}

type lineTok struct {
	lineNo int
	indent int
	text   string
	raw    string
}

// Unmarshal parses YAML bytes into out (which must be a non-nil pointer).
func Unmarshal(data []byte, out any) error {
	rv := reflect.ValueOf(out)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return errors.New("yamlmini: Unmarshal target must be a non-nil pointer")
	}
	root, err := ParseNode(string(data))
	if err != nil {
		return err
	}
	if root == nil || root.Kind == KindNull {
		return nil
	}
	return decodeNode(root, rv.Elem())
}

// ParseNode parses a YAML document string into a Node tree.
func ParseNode(src string) (*Node, error) {
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var lines []lineTok
	for idx, raw := range rawLines {
		if strings.TrimSpace(raw) == "" {
			lines = append(lines, lineTok{lineNo: idx + 1, indent: -1, text: "", raw: ""})
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent < len(raw) && raw[indent] == '\t' {
			return nil, fmt.Errorf("yaml line %d: tabs are not allowed for indentation", idx+1)
		}
		afterIndent := raw[indent:]
		trimmed := stripComment(afterIndent)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			lines = append(lines, lineTok{lineNo: idx + 1, indent: -1, text: "", raw: afterIndent})
			continue
		}
		lines = append(lines, lineTok{
			lineNo: idx + 1,
			indent: indent,
			text:   trimmed,
			raw:    afterIndent,
		})
	}

	pos := nextNonEmpty(lines, 0)
	if pos >= len(lines) {
		return &Node{Kind: KindNull}, nil
	}
	node, nextPos, err := parseBlock(lines, pos, lines[pos].indent)
	if err != nil {
		return nil, err
	}
	rem := nextNonEmpty(lines, nextPos)
	if rem < len(lines) {
		return nil, fmt.Errorf("yaml line %d: unexpected trailing content %q", lines[rem].lineNo, lines[rem].text)
	}
	return node, nil
}

func nextNonEmpty(lines []lineTok, i int) int {
	for i < len(lines) && lines[i].indent < 0 {
		i++
	}
	return i
}

func parseBlock(lines []lineTok, idx int, minIndent int) (*Node, int, error) {
	idx = nextNonEmpty(lines, idx)
	if idx >= len(lines) || lines[idx].indent < minIndent {
		return &Node{Kind: KindNull}, idx, nil
	}
	cur := lines[idx]
	if strings.HasPrefix(cur.text, "[") || strings.HasPrefix(cur.text, "{") {
		n, err := parseFlowValue(cur.text, cur.lineNo)
		return n, idx + 1, err
	}
	if isSeqLine(cur.text) {
		return parseSeq(lines, idx, cur.indent)
	}
	if _, _, ok := splitKeyVal(cur.text); ok {
		return parseMap(lines, idx, cur.indent)
	}
	n, err := parseScalarText(cur.text, cur.lineNo)
	return n, idx + 1, err
}

func isSeqLine(s string) bool {
	return s == "-" || strings.HasPrefix(s, "- ")
}

func parseSeq(lines []lineTok, idx int, seqIndent int) (*Node, int, error) {
	seq := &Node{Kind: KindSeq}
	for {
		idx = nextNonEmpty(lines, idx)
		if idx >= len(lines) || lines[idx].indent < seqIndent {
			break
		}
		if lines[idx].indent > seqIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation %d in sequence (expected %d)", lines[idx].lineNo, lines[idx].indent, seqIndent)
		}
		cur := lines[idx]
		if !isSeqLine(cur.text) {
			break
		}
		if cur.text == "-" {
			nextIdx := nextNonEmpty(lines, idx+1)
			if nextIdx >= len(lines) || lines[nextIdx].indent <= seqIndent {
				seq.Seq = append(seq.Seq, &Node{Kind: KindNull})
				idx = idx + 1
				continue
			}
			elem, after, err := parseBlock(lines, nextIdx, lines[nextIdx].indent)
			if err != nil {
				return nil, after, err
			}
			seq.Seq = append(seq.Seq, elem)
			idx = after
			continue
		}

		rest := cur.text[2:]
		extraSpaces := 0
		for extraSpaces < len(rest) && rest[extraSpaces] == ' ' {
			extraSpaces++
		}
		itemIndent := seqIndent + 2 + extraSpaces
		itemText := strings.TrimSpace(rest)

		if strings.HasPrefix(itemText, "[") || strings.HasPrefix(itemText, "{") {
			elem, err := parseFlowValue(itemText, cur.lineNo)
			if err != nil {
				return nil, idx, err
			}
			seq.Seq = append(seq.Seq, elem)
			idx++
			continue
		}

		if _, _, ok := splitKeyVal(itemText); ok {
			synthetic := make([]lineTok, len(lines))
			copy(synthetic, lines)
			synthetic[idx] = lineTok{
				lineNo: cur.lineNo,
				indent: itemIndent,
				text:   itemText,
				raw:    itemText,
			}
			elem, after, err := parseMap(synthetic, idx, itemIndent)
			if err != nil {
				return nil, after, err
			}
			seq.Seq = append(seq.Seq, elem)
			idx = after
			continue
		}

		elem, err := parseScalarText(itemText, cur.lineNo)
		if err != nil {
			return nil, idx, err
		}
		seq.Seq = append(seq.Seq, elem)
		idx++
	}
	return seq, idx, nil
}

func parseMap(lines []lineTok, idx int, mapIndent int) (*Node, int, error) {
	m := &Node{
		Kind: KindMap,
		Map:  make(map[string]*Node),
	}
	for {
		idx = nextNonEmpty(lines, idx)
		if idx >= len(lines) || lines[idx].indent < mapIndent {
			break
		}
		if lines[idx].indent > mapIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation %d in mapping (expected %d)", lines[idx].lineNo, lines[idx].indent, mapIndent)
		}
		cur := lines[idx]
		if isSeqLine(cur.text) {
			break
		}
		keyRaw, valText, ok := splitKeyVal(cur.text)
		if !ok {
			return nil, idx, fmt.Errorf("yaml line %d: expected key: value in mapping, got %q", cur.lineNo, cur.text)
		}
		keyNode, err := parseScalarText(keyRaw, cur.lineNo)
		if err != nil {
			return nil, idx, err
		}
		key := keyNode.Scalar

		if valText == "|" || valText == "|-" || valText == ">" || valText == ">-" {
			strVal, after := consumeBlockScalar(lines, idx+1, mapIndent, valText)
			putMap(m, key, &Node{Kind: KindScalar, Scalar: strVal, Quoted: true})
			idx = after
			continue
		}

		if valText == "" {
			nextIdx := nextNonEmpty(lines, idx+1)
			if nextIdx >= len(lines) || lines[nextIdx].indent < mapIndent {
				putMap(m, key, &Node{Kind: KindNull})
				idx = idx + 1
				continue
			}
			if lines[nextIdx].indent == mapIndent && isSeqLine(lines[nextIdx].text) {
				child, after, err := parseSeq(lines, nextIdx, mapIndent)
				if err != nil {
					return nil, after, err
				}
				putMap(m, key, child)
				idx = after
				continue
			}
			if lines[nextIdx].indent == mapIndent {
				putMap(m, key, &Node{Kind: KindNull})
				idx = idx + 1
				continue
			}
			child, after, err := parseBlock(lines, nextIdx, lines[nextIdx].indent)
			if err != nil {
				return nil, after, err
			}
			putMap(m, key, child)
			idx = after
			continue
		}

		if strings.HasPrefix(valText, "[") || strings.HasPrefix(valText, "{") {
			valNode, err := parseFlowValue(valText, cur.lineNo)
			if err != nil {
				return nil, idx, err
			}
			putMap(m, key, valNode)
			idx++
			continue
		}

		valNode, err := parseScalarText(valText, cur.lineNo)
		if err != nil {
			return nil, idx, err
		}
		putMap(m, key, valNode)
		idx++
	}
	return m, idx, nil
}

func putMap(m *Node, k string, v *Node) {
	if _, exists := m.Map[k]; !exists {
		m.Keys = append(m.Keys, k)
	}
	m.Map[k] = v
}

func consumeBlockScalar(lines []lineTok, idx int, parentIndent int, mode string) (string, int) {
	first := nextNonEmpty(lines, idx)
	if first >= len(lines) || lines[first].indent <= parentIndent {
		return "", idx
	}
	blockIndent := lines[first].indent
	var outLines []string
	i := idx
	for i < len(lines) {
		if lines[i].indent < 0 {
			outLines = append(outLines, "")
			i++
			continue
		}
		if lines[i].indent < blockIndent {
			break
		}
		pad := strings.Repeat(" ", lines[i].indent-blockIndent)
		outLines = append(outLines, pad+lines[i].raw)
		i++
	}
	for len(outLines) > 0 && outLines[len(outLines)-1] == "" {
		outLines = outLines[:len(outLines)-1]
	}
	sep := "\n"
	if strings.HasPrefix(mode, ">") {
		sep = " "
	}
	res := strings.Join(outLines, sep)
	if !strings.HasSuffix(mode, "-") && res != "" {
		res += "\n"
	}
	return res, i
}

func splitKeyVal(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && (i+1 == len(s) || s[i+1] == ' ') {
				key := strings.TrimSpace(s[:i])
				if key == "" {
					return "", "", false
				}
				val := strings.TrimSpace(s[i+1:])
				return key, val, true
			}
		}
	}
	return "", "", false
}

func stripComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if ch == '"' {
			inDouble = true
		} else if ch == '\'' {
			inSingle = true
		} else if ch == '#' {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return strings.TrimSpace(s)
}

func parseFlowValue(s string, lineNo int) (*Node, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("yaml line %d: unclosed flow sequence %q", lineNo, s)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		n := &Node{Kind: KindSeq}
		if inner == "" {
			return n, nil
		}
		parts, err := splitFlowItems(inner, lineNo)
		if err != nil {
			return nil, err
		}
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			var elem *Node
			if strings.HasPrefix(p, "[") || strings.HasPrefix(p, "{") {
				elem, err = parseFlowValue(p, lineNo)
			} else {
				elem, err = parseScalarText(p, lineNo)
			}
			if err != nil {
				return nil, err
			}
			n.Seq = append(n.Seq, elem)
		}
		return n, nil
	}
	if strings.HasPrefix(s, "{") {
		if !strings.HasSuffix(s, "}") {
			return nil, fmt.Errorf("yaml line %d: unclosed flow mapping %q", lineNo, s)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		n := &Node{Kind: KindMap, Map: make(map[string]*Node)}
		if inner == "" {
			return n, nil
		}
		parts, err := splitFlowItems(inner, lineNo)
		if err != nil {
			return nil, err
		}
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			kRaw, vRaw, ok := splitKeyVal(p)
			if !ok {
				return nil, fmt.Errorf("yaml line %d: invalid flow mapping entry %q", lineNo, p)
			}
			kn, err := parseScalarText(kRaw, lineNo)
			if err != nil {
				return nil, err
			}
			var vn *Node
			if vRaw == "" {
				vn = &Node{Kind: KindNull}
			} else if strings.HasPrefix(vRaw, "[") || strings.HasPrefix(vRaw, "{") {
				vn, err = parseFlowValue(vRaw, lineNo)
			} else {
				vn, err = parseScalarText(vRaw, lineNo)
			}
			if err != nil {
				return nil, err
			}
			putMap(n, kn.Scalar, vn)
		}
		return n, nil
	}
	return parseScalarText(s, lineNo)
}

func splitFlowItems(s string, lineNo int) ([]string, error) {
	var items []string
	inSingle := false
	inDouble := false
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("yaml line %d: unbalanced brackets in %q", lineNo, s)
			}
		case ',':
			if depth == 0 {
				items = append(items, s[start:i])
				start = i + 1
			}
		}
	}
	if inDouble || inSingle || depth != 0 {
		return nil, fmt.Errorf("yaml line %d: unterminated quote or bracket in %q", lineNo, s)
	}
	items = append(items, s[start:])
	return items, nil
}

func parseScalarText(s string, lineNo int) (*Node, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		unq, err := unquoteDouble(s[1:len(s)-1], lineNo)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindScalar, Scalar: unq, Quoted: true}, nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		inner := strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		return &Node{Kind: KindScalar, Scalar: inner, Quoted: true}, nil
	}
	if strings.HasPrefix(s, "\"") || strings.HasPrefix(s, "'") {
		return nil, fmt.Errorf("yaml line %d: unterminated quoted string %q", lineNo, s)
	}
	if s == "" || s == "~" || strings.EqualFold(s, "null") {
		return &Node{Kind: KindNull}, nil
	}
	return &Node{Kind: KindScalar, Scalar: s, Quoted: false}, nil
}

func unquoteDouble(inner string, lineNo int) (string, error) {
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] != '\\' {
			b.WriteByte(inner[i])
			continue
		}
		i++
		if i >= len(inner) {
			return "", fmt.Errorf("yaml line %d: trailing backslash in string", lineNo)
		}
		switch inner[i] {
		case '"', '\\', '/':
			b.WriteByte(inner[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '0':
			b.WriteByte(0)
		default:
			b.WriteByte(inner[i])
		}
	}
	return b.String(), nil
}

func decodeNode(n *Node, dst reflect.Value) error {
	if n == nil || n.Kind == KindNull {
		return nil
	}
	if dst.Kind() == reflect.Ptr {
		if dst.IsNil() {
			dst.Set(reflect.New(dst.Type().Elem()))
		}
		return decodeNode(n, dst.Elem())
	}
	if dst.Kind() == reflect.Interface {
		dst.Set(reflect.ValueOf(nodeToAny(n)))
		return nil
	}

	switch dst.Kind() {
	case reflect.String:
		if n.Kind != KindScalar {
			return fmt.Errorf("yamlmini: expected string scalar, got kind %d", n.Kind)
		}
		dst.SetString(n.Scalar)
		return nil

	case reflect.Bool:
		if n.Kind != KindScalar {
			return fmt.Errorf("yamlmini: expected bool scalar")
		}
		switch strings.ToLower(n.Scalar) {
		case "true", "yes", "on":
			dst.SetBool(true)
		case "false", "no", "off":
			dst.SetBool(false)
		default:
			return fmt.Errorf("yamlmini: invalid boolean %q", n.Scalar)
		}
		return nil

	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n.Kind != KindScalar {
			return fmt.Errorf("yamlmini: expected integer scalar")
		}
		iv, err := strconv.ParseInt(n.Scalar, 0, dst.Type().Bits())
		if err != nil {
			return fmt.Errorf("yamlmini: invalid integer %q: %w", n.Scalar, err)
		}
		dst.SetInt(iv)
		return nil

	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if n.Kind != KindScalar {
			return fmt.Errorf("yamlmini: expected unsigned integer scalar")
		}
		uv, err := strconv.ParseUint(n.Scalar, 0, dst.Type().Bits())
		if err != nil {
			return fmt.Errorf("yamlmini: invalid uint %q: %w", n.Scalar, err)
		}
		dst.SetUint(uv)
		return nil

	case reflect.Float32, reflect.Float64:
		if n.Kind != KindScalar {
			return fmt.Errorf("yamlmini: expected float scalar")
		}
		fv, err := strconv.ParseFloat(n.Scalar, dst.Type().Bits())
		if err != nil {
			return fmt.Errorf("yamlmini: invalid float %q: %w", n.Scalar, err)
		}
		dst.SetFloat(fv)
		return nil

	case reflect.Slice:
		if n.Kind != KindSeq {
			return fmt.Errorf("yamlmini: expected sequence for slice %s", dst.Type())
		}
		sl := reflect.MakeSlice(dst.Type(), len(n.Seq), len(n.Seq))
		for i, elemNode := range n.Seq {
			if err := decodeNode(elemNode, sl.Index(i)); err != nil {
				return err
			}
		}
		dst.Set(sl)
		return nil

	case reflect.Map:
		if n.Kind != KindMap {
			return fmt.Errorf("yamlmini: expected mapping for map %s", dst.Type())
		}
		if dst.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("yamlmini: only string map keys are supported")
		}
		mp := reflect.MakeMapWithSize(dst.Type(), len(n.Map))
		elemType := dst.Type().Elem()
		for _, k := range n.Keys {
			valNode := n.Map[k]
			ev := reflect.New(elemType).Elem()
			if err := decodeNode(valNode, ev); err != nil {
				return err
			}
			mp.SetMapIndex(reflect.ValueOf(k).Convert(dst.Type().Key()), ev)
		}
		dst.Set(mp)
		return nil

	case reflect.Struct:
		if n.Kind != KindMap {
			return fmt.Errorf("yamlmini: expected mapping for struct %s", dst.Type())
		}
		fieldMap := structFieldsByYAMLTag(dst.Type())
		for _, k := range n.Keys {
			idx, ok := fieldMap[strings.ToLower(k)]
			if !ok {
				continue
			}
			if err := decodeNode(n.Map[k], dst.Field(idx)); err != nil {
				return fmt.Errorf("%s.%s: %w", dst.Type().Name(), k, err)
			}
		}
		return nil

	default:
		return fmt.Errorf("yamlmini: unsupported target type %s", dst.Type())
	}
}

func nodeToAny(n *Node) any {
	if n == nil || n.Kind == KindNull {
		return nil
	}
	switch n.Kind {
	case KindScalar:
		if !n.Quoted {
			if strings.EqualFold(n.Scalar, "true") {
				return true
			}
			if strings.EqualFold(n.Scalar, "false") {
				return false
			}
			if iv, err := strconv.ParseInt(n.Scalar, 10, 64); err == nil {
				return iv
			}
		}
		return n.Scalar
	case KindSeq:
		out := make([]any, len(n.Seq))
		for i, c := range n.Seq {
			out[i] = nodeToAny(c)
		}
		return out
	case KindMap:
		out := make(map[string]any, len(n.Map))
		for _, k := range n.Keys {
			out[k] = nodeToAny(n.Map[k])
		}
		return out
	default:
		return nil
	}
}

type fieldMeta struct {
	index     int
	name      string
	omitempty bool
}

func parseStructFields(t reflect.Type) []fieldMeta {
	var out []fieldMeta
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("yaml")
		if tag == "-" {
			continue
		}
		name := strings.ToLower(f.Name)
		omitempty := false
		if tag != "" {
			parts := strings.Split(tag, ",")
			if parts[0] != "" {
				name = parts[0]
			}
			for _, opt := range parts[1:] {
				if opt == "omitempty" {
					omitempty = true
				}
			}
		}
		out = append(out, fieldMeta{
			index:     i,
			name:      name,
			omitempty: omitempty,
		})
	}
	return out
}

func structFieldsByYAMLTag(t reflect.Type) map[string]int {
	metas := parseStructFields(t)
	m := make(map[string]int, len(metas))
	for _, fm := range metas {
		m[strings.ToLower(fm.name)] = fm.index
	}
	return m
}

// Marshal serializes Go structs, maps, slices, and scalars into clean YAML 1.2 bytes.
func Marshal(v any) ([]byte, error) {
	var b strings.Builder
	if err := encodeValue(&b, reflect.ValueOf(v), 0, false); err != nil {
		return nil, err
	}
	res := b.String()
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return []byte(res), nil
}

func encodeValue(b *strings.Builder, rv reflect.Value, indent int, inlineFirst bool) error {
	for rv.Kind() == reflect.Ptr || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			b.WriteString("null")
			return nil
		}
		rv = rv.Elem()
	}

	switch rv.Kind() {
	case reflect.String:
		b.WriteString(formatScalarString(rv.String()))
		return nil
	case reflect.Bool:
		if rv.Bool() {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(rv.Int(), 10))
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		b.WriteString(strconv.FormatUint(rv.Uint(), 10))
		return nil
	case reflect.Float32, reflect.Float64:
		b.WriteString(strconv.FormatFloat(rv.Float(), 'f', -1, 64))
		return nil

	case reflect.Slice:
		if rv.Len() == 0 {
			b.WriteString("[]")
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if i > 0 || !inlineFirst {
				if i > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(strings.Repeat(" ", indent))
			}
			elem := derefValue(rv.Index(i))
			b.WriteString("- ")
			if err := encodeValue(b, elem, indent+2, true); err != nil {
				return err
			}
		}
		return nil

	case reflect.Map:
		if rv.Len() == 0 {
			b.WriteString("{}")
			return nil
		}
		keys := make([]string, 0, rv.Len())
		keyVals := make(map[string]reflect.Value, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			ks := fmt.Sprint(iter.Key().Interface())
			keys = append(keys, ks)
			keyVals[ks] = iter.Value()
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 || !inlineFirst {
				if i > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(strings.Repeat(" ", indent))
			}
			b.WriteString(formatKeyString(k))
			val := derefValue(keyVals[k])
			if isNonEmptyCompound(val) {
				b.WriteString(":\n")
				if err := encodeValue(b, val, indent+2, false); err != nil {
					return err
				}
			} else {
				b.WriteString(": ")
				if err := encodeValue(b, val, indent+2, true); err != nil {
					return err
				}
			}
		}
		return nil

	case reflect.Struct:
		metas := parseStructFields(rv.Type())
		written := 0
		for _, fm := range metas {
			fv := rv.Field(fm.index)
			if fm.omitempty && isEmptyValue(fv) {
				continue
			}
			if written > 0 || !inlineFirst {
				if written > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(strings.Repeat(" ", indent))
			}
			written++
			b.WriteString(fm.name)
			val := derefValue(fv)
			if isNonEmptyCompound(val) {
				b.WriteString(":\n")
				if err := encodeValue(b, val, indent+2, false); err != nil {
					return err
				}
			} else {
				b.WriteString(": ")
				if err := encodeValue(b, val, indent+2, true); err != nil {
					return err
				}
			}
		}
		if written == 0 {
			b.WriteString("{}")
		}
		return nil

	default:
		return fmt.Errorf("yamlmini: unsupported marshal type %s", rv.Type())
	}
}

func derefValue(rv reflect.Value) reflect.Value {
	for rv.Kind() == reflect.Ptr || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return rv
		}
		rv = rv.Elem()
	}
	return rv
}

func isNonEmptyCompound(rv reflect.Value) bool {
	if !rv.IsValid() || (rv.Kind() == reflect.Ptr && rv.IsNil()) {
		return false
	}
	switch rv.Kind() {
	case reflect.Struct:
		metas := parseStructFields(rv.Type())
		for _, fm := range metas {
			if !fm.omitempty || !isEmptyValue(rv.Field(fm.index)) {
				return true
			}
		}
		return false
	case reflect.Map, reflect.Slice:
		return rv.Len() > 0
	default:
		return false
	}
}

func isEmptyValue(rv reflect.Value) bool {
	switch rv.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	case reflect.Interface, reflect.Ptr:
		return rv.IsNil()
	case reflect.Struct:
		metas := parseStructFields(rv.Type())
		for _, fm := range metas {
			if !isEmptyValue(rv.Field(fm.index)) {
				return false
			}
		}
		return true
	}
	return false
}

func formatKeyString(s string) string {
	if needsQuotes(s) {
		return quoteDouble(s)
	}
	return s
}

func formatScalarString(s string) string {
	if s == "" || needsQuotes(s) {
		return quoteDouble(s)
	}
	return s
}

func needsQuotes(s string) bool {
	if s == "" || strings.TrimSpace(s) != s {
		return true
	}
	lower := strings.ToLower(s)
	switch lower {
	case "true", "false", "null", "~", "yes", "no", "on", "off":
		return true
	}
	if _, err := strconv.ParseInt(s, 0, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ':', '#', '*', '?', '[', ']', '{', '}', ',', '&', '!', '%', '@', '`', '"', '\'', '\\', '\n', '\r', '\t', '|', '>':
			return true
		}
	}
	if strings.HasPrefix(s, "-") {
		return true
	}
	return false
}

func quoteDouble(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
