package discovery

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

var ErrInvalidBencode = errors.New("invalid bencode")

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

// BencodeDecode decodes a single bencoded value (returns string/[]byte as string, int as int64,
// list as []any, dict as map[string]any).
func BencodeDecode(data []byte) (any, error) {
	val, _, err := decodeValue(data, 0)
	return val, err
}

func decodeValue(data []byte, pos int) (any, int, error) {
	if pos >= len(data) {
		return nil, pos, ErrInvalidBencode
	}
	switch data[pos] {
	case 'i':
		end := bytes.IndexByte(data[pos+1:], 'e')
		if end < 0 {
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
			item, next, err := decodeValue(data, pos)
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
			keyAny, next, err := decodeValue(data, pos)
			if err != nil {
				return nil, pos, err
			}
			keyBytes, ok := keyAny.([]byte)
			if !ok {
				return nil, pos, ErrInvalidBencode
			}
			val, next2, err := decodeValue(data, next)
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
		if colon < 0 {
			return nil, pos, ErrInvalidBencode
		}
		n, err := strconv.Atoi(string(data[pos : pos+colon]))
		if err != nil || n < 0 {
			return nil, pos, ErrInvalidBencode
		}
		start := pos + colon + 1
		if start+n > len(data) {
			return nil, pos, ErrInvalidBencode
		}
		out := make([]byte, n)
		copy(out, data[start:start+n])
		return out, start + n, nil
	}
}
