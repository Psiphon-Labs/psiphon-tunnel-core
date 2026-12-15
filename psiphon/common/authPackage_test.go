/*
 * Copyright (c) 2016, Psiphon Inc.
 * All rights reserved.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

package common

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/ioutil"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
)

func TestAuthenticatedPackage(t *testing.T) {

	signingPublicKey, signingPrivateKey, err := GenerateAuthenticatedDataPackageKeys()
	if err != nil {
		t.Fatalf("GenerateAuthenticatedDataPackageKeys failed: %s", err)
	}

	expectedContent := "TestAuthenticatedPackage"

	packagePayload, err := WriteAuthenticatedDataPackage(
		expectedContent,
		signingPublicKey,
		signingPrivateKey)
	if err != nil {
		t.Fatalf("WriteAuthenticatedDataPackage failed: %s", err)
	}

	tempFileName, err := makeTempFile(packagePayload)
	if err != nil {
		t.Fatalf("makeTempFile failed: %s", err)
	}
	defer os.Remove(tempFileName)

	wrongSigningPublicKey, _, err := GenerateAuthenticatedDataPackageKeys()
	if err != nil {
		t.Fatalf("GenerateAuthenticatedDataPackageKeys failed: %s", err)
	}

	packageJSON, err := Decompress(CompressionZlib, packagePayload)
	if err != nil {
		t.Fatalf("Uncompress failed: %s", err)
	}

	var authDataPackage AuthenticatedDataPackage
	err = json.Unmarshal(packageJSON, &authDataPackage)
	if err != nil {
		t.Fatalf("Unmarshal failed: %s", err)
	}
	authDataPackage.Data = "TamperedData"

	tamperedPackageJSON, err := json.Marshal(&authDataPackage)
	if err != nil {
		t.Fatalf("Marshal failed: %s", err)
	}

	tamperedPackagePayload, err := Compress(CompressionZlib, tamperedPackageJSON)
	if err != nil {
		t.Fatalf("Compress failed: %s", err)
	}

	tamperedTempFileName, err := makeTempFile(tamperedPackagePayload)
	if err != nil {
		t.Fatalf("makeTempFile failed: %s", err)
	}
	defer os.Remove(tamperedTempFileName)

	t.Run("read package: success", func(t *testing.T) {
		content, err := ReadAuthenticatedDataPackage(
			packagePayload, true, signingPublicKey)
		if err != nil {
			t.Fatalf("ReadAuthenticatedDataPackage failed: %s", err)
		}
		if content != expectedContent {
			t.Fatalf(
				"unexpected package content: expected %s got %s",
				expectedContent, content)
		}
	})

	t.Run("streaming read package: success", func(t *testing.T) {
		file, err := os.Open(tempFileName)
		if err != nil {
			t.Fatalf("Open failed: %s", err)
		}
		defer file.Close()
		contentReader, err := NewAuthenticatedDataPackageReader(
			file, signingPublicKey)
		if err != nil {
			t.Fatalf("NewAuthenticatedDataPackageReader failed: %s", err)
		}
		content, err := ioutil.ReadAll(contentReader)
		if err != nil {
			t.Fatalf("ReadAll failed: %s", err)
		}
		if string(content) != expectedContent {
			t.Fatalf(
				"unexpected package content: expected %s got %s",
				expectedContent, content)
		}
	})

	for _, field := range []string{"data", "signingPublicKeyDigest", "signature"} {
		t.Run("streaming read package: duplicate "+field, func(t *testing.T) {
			var duplicateJSON []byte
			if field == "data" {
				split := len(expectedContent) / 2
				duplicateJSON = bytes.Replace(packageJSON, []byte(expectedContent),
					[]byte(expectedContent[:split]+`","data":"`+expectedContent[split:]), 1)
			} else {
				duplicateJSON = bytes.Replace(packageJSON, []byte(`"`+field+`":`),
					[]byte(`"`+field+`":"","`+field+`":`), 1)
			}
			duplicatePayload, err := Compress(CompressionZlib, duplicateJSON)
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewAuthenticatedDataPackageReader(
				bytes.NewReader(duplicatePayload), signingPublicKey)
			if err == nil {
				t.Fatal("NewAuthenticatedDataPackageReader accepted duplicate field")
			}
		})
	}

	t.Run("read package: wrong signing key", func(t *testing.T) {
		_, err = ReadAuthenticatedDataPackage(
			packagePayload, true, wrongSigningPublicKey)
		if err == nil {
			t.Fatalf("ReadAuthenticatedDataPackage unexpectedly succeeded")
		}
	})

	t.Run("streaming read package: wrong signing key", func(t *testing.T) {
		file, err := os.Open(tempFileName)
		if err != nil {
			t.Fatalf("Open failed: %s", err)
		}
		defer file.Close()
		_, err = NewAuthenticatedDataPackageReader(
			file, wrongSigningPublicKey)
		if err == nil {
			t.Fatalf("NewAuthenticatedDataPackageReader unexpectedly succeeded")
		}
	})

	t.Run("read package: tampered data", func(t *testing.T) {
		_, err = ReadAuthenticatedDataPackage(
			tamperedPackagePayload, true, signingPublicKey)
		if err == nil {
			t.Fatalf("ReadAuthenticatedDataPackage unexpectedly succeeded")
		}
	})

	t.Run("streaming read package: tampered data", func(t *testing.T) {
		file, err := os.Open(tamperedTempFileName)
		if err != nil {
			t.Fatalf("Open failed: %s", err)
		}
		defer file.Close()
		_, err = NewAuthenticatedDataPackageReader(
			file, signingPublicKey)
		if err == nil {
			t.Fatalf("NewAuthenticatedDataPackageReader unexpectedly succeeded")
		}
	})

	t.Run("streaming read package: maximum decompressed size", func(t *testing.T) {

		// The package is authentic, so the size limit is the only reason
		// for a read to fail.

		largeContent := strings.Repeat("a", 65536)

		largePackagePayload, err := WriteAuthenticatedDataPackage(
			largeContent, signingPublicKey, signingPrivateKey)
		if err != nil {
			t.Fatalf("WriteAuthenticatedDataPackage failed: %s", err)
		}

		_, err = newAuthenticatedDataPackageReader(
			bytes.NewReader(largePackagePayload), signingPublicKey, 1024)
		if err == nil {
			t.Fatalf("newAuthenticatedDataPackageReader unexpectedly succeeded")
		}

		reader, err := NewAuthenticatedDataPackageReader(
			bytes.NewReader(largePackagePayload), signingPublicKey)
		if err != nil {
			t.Fatalf("NewAuthenticatedDataPackageReader failed: %s", err)
		}
		content, err := ioutil.ReadAll(reader)
		if err != nil {
			t.Fatalf("ReadAll failed: %s", err)
		}
		if string(content) != largeContent {
			t.Fatalf("unexpected package content")
		}
	})

	t.Run("streaming read package: maximum value size", func(t *testing.T) {

		// base64 decoding ignores newlines, so the padded signature is
		// still valid, and the size limit is the only reason for a read to
		// fail.

		padding := strings.Repeat("\n", maxAuthenticatedDataPackageInMemoryItemSize)

		signatureJSON := []byte(`"signature":"`)
		if !bytes.Contains(packageJSON, signatureJSON) {
			t.Fatalf("unexpected package JSON")
		}
		paddedJSON := bytes.Replace(
			packageJSON,
			signatureJSON,
			append(signatureJSON, []byte(padding)...),
			1)

		paddedPackagePayload, err := Compress(CompressionZlib, paddedJSON)
		if err != nil {
			t.Fatalf("Compress failed: %s", err)
		}

		_, err = NewAuthenticatedDataPackageReader(
			bytes.NewReader(paddedPackagePayload), signingPublicKey)
		if err == nil {
			t.Fatalf("NewAuthenticatedDataPackageReader unexpectedly succeeded")
		}
	})

	t.Run("streaming read package: maximum key size", func(t *testing.T) {

		// A package with an unexpected key fails in any case. Check that the
		// key size limit is the reason, so that the key is not held in
		// memory or included in the error.

		longKey := strings.Repeat("a", maxAuthenticatedDataPackageInMemoryItemSize+1)

		longKeyPackagePayload, err := Compress(
			CompressionZlib, []byte(`{"`+longKey+`":""}`))
		if err != nil {
			t.Fatalf("Compress failed: %s", err)
		}

		_, err = NewAuthenticatedDataPackageReader(
			bytes.NewReader(longKeyPackagePayload), signingPublicKey)
		if err == nil {
			t.Fatalf("NewAuthenticatedDataPackageReader unexpectedly succeeded")
		}
		if !strings.Contains(err.Error(), "key too long") {
			t.Fatalf("unexpected error length: %d", len(err.Error()))
		}
	})
}

func BenchmarkAuthenticatedPackage(b *testing.B) {

	signingPublicKey, signingPrivateKey, err := GenerateAuthenticatedDataPackageKeys()
	if err != nil {
		b.Fatalf("GenerateAuthenticatedDataPackageKeys failed: %s", err)
	}

	data := make([]byte, 104857600)
	rand.Read(data)

	packagePayload, err := WriteAuthenticatedDataPackage(
		base64.StdEncoding.EncodeToString(data),
		signingPublicKey,
		signingPrivateKey)
	if err != nil {
		b.Fatalf("WriteAuthenticatedDataPackage failed: %s", err)
	}

	tempFileName, err := makeTempFile(packagePayload)
	if err != nil {
		b.Fatalf("makeTempFile failed: %s", err)
	}
	defer os.Remove(tempFileName)

	b.Run("read package", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, err := ReadAuthenticatedDataPackage(
				packagePayload, true, signingPublicKey)
			if err != nil {
				b.Fatalf("ReadAuthenticatedDataPackage failed: %s", err)
			}
		}
	})

	b.Run("streaming read package", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			file, err := os.Open(tempFileName)
			if err != nil {
				b.Fatalf("Open failed: %s", err)
			}
			contentReader, err := NewAuthenticatedDataPackageReader(
				file, signingPublicKey)
			if err != nil {
				file.Close()
				b.Fatalf("NewAuthenticatedDataPackageReader failed: %s", err)
			}
			_, err = io.Copy(ioutil.Discard, contentReader)
			if err != nil {
				file.Close()
				b.Fatalf("Read failed: %s", err)
			}
			file.Close()
		}
	})
}

func makeTempFile(data []byte) (string, error) {
	file, err := ioutil.TempFile("", "authPackage_test")
	if err != nil {
		return "", errors.Trace(err)
	}
	defer file.Close()
	_, err = file.Write(data)
	if err != nil {
		return "", errors.Trace(err)
	}
	return file.Name(), nil
}
