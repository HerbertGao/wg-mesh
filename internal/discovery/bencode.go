package discovery

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const (
	maxBencodeDepth     = 16
	maxBencodeElements  = 2048
	maxBencodeStringLen = 512 * 1024
)

var (
	ErrInvalidBencode    = errors.New("invalid bencode")
	ErrBencodeTooDeep    = errors.New("bencode nesting depth exceeded")
	ErrBencodeTooComplex = errors.New("bencode element limit exceeded")
)

// BencodeEncode encodes Go values (string, []byte, int, int64, []any, map[string]any) to bencode.
func BencodeEncode(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case string:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.WriteString(val)
	case []byte:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.Write(val)
	case int:
		buf.WriteByte('i')
		buf.WriteString(strconv.Itoa(val))
		buf.WriteByte('e')
	case int64:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatInt(val, 10))
		buf.WriteByte('e')
	case uint16:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatUint(uint64(val), 10))
		buf.WriteByte('e')
	case []any:
		buf.WriteByte('l')
		for _, item := range val {
			if err := encodeValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case map[string]any:
		buf.WriteByte('d')
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			buf.WriteString(strconv.Itoa(len(k)))
			buf.WriteByte(':')
			buf.WriteString(k)
			if err := encodeValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	default:
		return fmt.Errorf("unsupported bencode type %T", v)
	}
	return nil
}

// BencodeDecode decodes a single bencoded value with strict overflow, nesting depth, and element limits.
func BencodeDecode(data []byte) (any, error) {
	count := 0
	val, _, err := decodeValue(data, 0, 0, &count)
	return val, err
}

func decodeValue(data []byte, pos int, depth int, count *int) (any, int, error) {
	if depth > maxBencodeDepth {
		return nil, pos, ErrBencodeTooDeep
	}
	*count++
	if *count > maxBencodeElements {
		return nil, pos, ErrBencodeTooComplex
	}
	if pos < 0 || pos >= len(data) {
		return nil, pos, ErrInvalidBencode
	}
	switch data[pos] {
	case 'i':
		end := bytes.IndexByte(data[pos+1:], 'e')
		if end <= 0 || end > 24 {
			return nil, pos, ErrInvalidBencode
		}
		numBytes := data[pos+1 : pos+1+end]
		n, err := strconv.ParseInt(string(numBytes), 10, 64)
		if err != nil {
			return nil, pos, ErrInvalidBencode
		}
		return n, pos + 1 + end + 1, nil
	case 'l':
		pos++
		list := make([]any, 0)
		for pos < len(data) && data[pos] != 'e' {
			item, next, err := decodeValue(data, pos, depth+1, count)
			if err != nil {
				return nil, pos, err
			}
			list = append(list, item)
			pos = next
		}
		if pos >= len(data) || data[pos] != 'e' {
			return nil, pos, ErrInvalidBencode
		}
		return list, pos + 1, nil
	case 'd':
		pos++
		dict := make(map[string]any)
		for pos < len(data) && data[pos] != 'e' {
			keyAny, next, err := decodeValue(data, pos, depth+1, count)
			if err != nil {
				return nil, pos, err
			}
			keyBytes, ok := keyAny.([]byte)
			if !ok {
				return nil, pos, ErrInvalidBencode
			}
			val, next2, err := decodeValue(data, next, depth+1, count)
			if err != nil {
				return nil, next, err
			}
			dict[string(keyBytes)] = val
			pos = next2
		}
		if pos >= len(data) || data[pos] != 'e' {
			return nil, pos, ErrInvalidBencode
		}
		return dict, pos + 1, nil
	default:
		if data[pos] < '0' || data[pos] > '9' {
			return nil, pos, ErrInvalidBencode
		}
		colon := bytes.IndexByte(data[pos:], ':')
		if colon <= 0 || colon > 19 {
			return nil, pos, ErrInvalidBencode
		}
		lenBytes := data[pos : pos+colon]
		for _, ch := range lenBytes {
			if ch < '0' || ch > '9' {
				return nil, pos, ErrInvalidBencode
			}
		}
		n64, err := strconv.ParseInt(string(lenBytes), 10, 64)
		if err != nil || n64 < 0 || n64 > maxBencodeStringLen {
			return nil, pos, ErrInvalidBencode
		}
		start := pos + colon + 1
		if start > len(data) || n64 > int64(len(data)-start) {
			return nil, pos, ErrInvalidBencode
		}
		n := int(n64)
		out := make([]byte, n)
		copy(out, data[start:start+n])
		return out, start + n, nil
	}
}
