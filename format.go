package rypt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"uuid"
)

// An encrypted file is a header, then the contents in chunks.
//
// The header, with integers in big-endian order:
//
//	magic             4 bytes, "RYPT"
//	version           1 byte, 2 (version 1 was for the api.rypt.dev API)
//	key ID            16 bytes, the UUID of the rypt key
//	wrapped key size  2 bytes, 1 to 4096
//	wrapped data key  as the API returned it, decoded from base64
//
// Each chunk is 64 KiB of the contents, encrypted with AES-256-GCM: a random
// 12-byte nonce, the ciphertext, and a 16-byte tag. Only the last chunk can
// be shorter, and an empty file has one empty chunk. The additional data is
// the whole header, the chunk's number, from 0, in 8 bytes, then 1 for the
// last chunk or 0 for any other. So a file that was cut short, extended,
// reordered, or changed in any other way does not decrypt.
//
// The nonces are random, not counted, because FIPS 140 only allows nonces
// that the cryptographic module generates.
const (
	magic          = "RYPT"
	version        = 2
	chunkSize      = 64 * 1024
	chunkOverhead  = 12 + 16 // nonce and tag
	dataKeySize    = 32
	maxWrappedSize = 4096
)

var errDamaged = errors.New("the file is damaged, incomplete, or was changed")

// Encrypt encrypts src to dst with a new data key, which it wraps with the key
// keyID. The API never receives the contents of src. If Encrypt returns an
// error, what it wrote to dst is incomplete.
func (c *Client) Encrypt(ctx context.Context, keyID string, dst io.Writer, src io.Reader) error {
	id, err := uuid.Parse(keyID)
	if err != nil {
		return fmt.Errorf("rypt: key ID %q is not a UUID", keyID)
	}

	// With no data key in the request, the server generates one.
	res, err := c.Wrap(ctx, WrapRequest{KeyID: id.String()})
	if err != nil {
		return fmt.Errorf("get a data key: %w", err)
	}
	defer clear(res.DataKey)

	if len(res.WrappedDataKey) > maxWrappedSize {
		return errors.New("the wrapped data key is too long")
	}

	header := []byte(magic)
	header = append(header, version)
	header = append(header, id[:]...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(res.WrappedDataKey)))
	header = append(header, res.WrappedDataKey...)

	aead, err := newAEAD(res.DataKey)
	if err != nil {
		return err
	}
	if _, err := dst.Write(header); err != nil {
		return err
	}

	return eachChunk(ctx, src, chunkSize, header, func(chunk, aad []byte) error {
		_, err := dst.Write(aead.Seal(chunk[:0], nil, chunk, aad))
		return err
	})
}

// Decrypt decrypts src, which [Client.Encrypt] or the rypt command encrypted,
// to dst. The key ID is in src.
//
// Decrypt writes each chunk as soon as it has checked it, so it can write part
// of the contents and then fail. If it returns an error, what it wrote to dst
// is incomplete and must not be used.
func (c *Client) Decrypt(ctx context.Context, dst io.Writer, src io.Reader) error {
	header, keyID, wrapped, err := readHeader(src)
	if err != nil {
		return err
	}

	res, err := c.Unwrap(ctx, UnwrapRequest{KeyID: keyID.String(), WrappedDataKey: wrapped})
	if err != nil {
		return fmt.Errorf("unwrap the data key with key %s: %w", keyID, err)
	}
	defer clear(res.DataKey)

	aead, err := newAEAD(res.DataKey)
	if err != nil {
		return err
	}

	return eachChunk(ctx, src, chunkSize+chunkOverhead, header, func(chunk, aad []byte) error {
		plaintext, err := aead.Open(chunk[:0], nil, chunk, aad)
		if err != nil {
			return errDamaged
		}
		_, err = dst.Write(plaintext)
		return err
	})
}

// readHeader reads a header, and returns all of its bytes and its fields.
func readHeader(r io.Reader) (header []byte, keyID uuid.UUID, wrapped []byte, err error) {
	var buf bytes.Buffer
	r = io.TeeReader(r, &buf)

	var fields struct {
		Magic       [len(magic)]byte
		Version     uint8
		KeyID       uuid.UUID
		WrappedSize uint16
	}
	err = binary.Read(r, binary.BigEndian, &fields)
	isShort := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)

	switch {
	case err != nil && !isShort:
		return nil, keyID, nil, err
	case !bytes.HasPrefix(buf.Bytes(), []byte(magic)):
		return nil, keyID, nil, errors.New("not a file that rypt encrypted")
	case isShort:
		return nil, keyID, nil, errDamaged
	case fields.Version != version:
		return nil, keyID, nil, fmt.Errorf("unsupported file version %d", fields.Version)
	case fields.WrappedSize == 0 || fields.WrappedSize > maxWrappedSize:
		return nil, keyID, nil, errDamaged
	}

	wrapped = make([]byte, fields.WrappedSize)
	if _, err := io.ReadFull(r, wrapped); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, keyID, nil, errDamaged
	} else if err != nil {
		return nil, keyID, nil, err
	}

	return buf.Bytes(), fields.KeyID, wrapped, nil
}

// newAEAD returns an AEAD that makes its own nonces and puts them in the
// ciphertext.
func newAEAD(dataKey []byte) (cipher.AEAD, error) {
	// AES also takes shorter keys, but the format does not.
	if len(dataKey) != dataKeySize {
		return nil, fmt.Errorf("the data key is %d bytes, not %d", len(dataKey), dataKeySize)
	}

	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}

// eachChunk calls fn with each chunk of r and its additional data. Every
// chunk but the last is size bytes. The chunk has room to be encrypted in
// place, and is only valid during the call.
func eachChunk(ctx context.Context, r io.Reader, size int, header []byte, fn func(chunk, aad []byte) error) error {
	br := bufio.NewReader(r)
	buf := make([]byte, size, size+chunkOverhead)
	aad := append(bytes.Clone(header), make([]byte, 9)...)
	position := aad[len(header):]

	for i := uint64(0); ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		n, err := io.ReadFull(br, buf)
		if err == nil {
			_, err = br.Peek(1) // is there another chunk?
		}
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return err
		}

		binary.BigEndian.PutUint64(position, i)
		if last {
			position[8] = 1
		}
		if err := fn(buf[:n], aad); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}
