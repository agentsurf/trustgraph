package segment

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// MaxDecoded bounds a decoded segment, so a hostile file cannot exhaust
// memory.
const MaxDecoded = 256 << 20

// Encode joins lines with newlines and compresses them. A line is one event
// in canonical JSON, which never contains a newline.
func Encode(lines [][]byte) ([]byte, error) {
	if len(lines) == 0 {
		return nil, errors.New("a segment has at least one line")
	}
	var plain bytes.Buffer
	for i, l := range lines {
		if len(l) == 0 || bytes.IndexByte(l, '\n') >= 0 {
			return nil, fmt.Errorf("line %d is empty or holds a newline", i+1)
		}
		plain.Write(l)
		plain.WriteByte('\n')
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(plain.Bytes(), nil), nil
}

// Decode returns the lines of a compressed segment.
func Decode(data []byte) ([][]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderMaxMemory(MaxDecoded))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	plain, err := io.ReadAll(io.LimitReader(dec, MaxDecoded+1))
	if err != nil {
		return nil, fmt.Errorf("segment is not valid zstd: %w", err)
	}
	if len(plain) > MaxDecoded {
		return nil, errors.New("segment is larger than the decode limit")
	}
	return SplitLines(plain)
}

// SplitLines splits decompressed segment text into its lines. Every line,
// including the last, ends with a newline.
func SplitLines(plain []byte) ([][]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("segment is empty")
	}
	if plain[len(plain)-1] != '\n' {
		return nil, errors.New("segment does not end with a newline")
	}
	lines := bytes.Split(plain[:len(plain)-1], []byte{'\n'})
	for i, l := range lines {
		if len(l) == 0 {
			return nil, fmt.Errorf("line %d is empty", i+1)
		}
	}
	return lines, nil
}
