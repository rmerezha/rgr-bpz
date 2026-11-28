package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
)

type HandshakePacket struct {
	Type        string `json:"type"`
	Message     string `json:"message,omitempty"`
	Random      string `json:"random,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	Payload     string `json:"payload,omitempty"`
}

func main() {
	fmt.Println("=== TLS/SSL CLIENT ===")

	caPEM, err := os.ReadFile("ca.crt")
	if err != nil {
		log.Fatalf("Error: ca.crt file not found. Run server.go first! (%v)", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		log.Fatal("Failed to load root CA certificate")
	}

	conn, err := net.Dial("tcp", "localhost:8443")
	if err != nil {
		log.Fatalf("Failed to connect to server: %v", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	clientRandom := make([]byte, 32)
	if _, err := rand.Read(clientRandom); err != nil {
		log.Fatalf("Failed to generate ClientRandom: %v", err)
	}
	clientRandomHex := hex.EncodeToString(clientRandom)

	clientHello := HandshakePacket{
		Type:    "CLIENT_HELLO",
		Message: "hello",
		Random:  clientRandomHex,
	}
	if err := sendPacket(conn, clientHello); err != nil {
		log.Fatalf("Failed to send ClientHello: %v", err)
	}
	fmt.Printf("[Step 1] Sent ClientHello: \"%s\" | ClientRandom: %s...\n",
		clientHello.Message, clientRandomHex[:16])

	serverHello, err := readPacket(reader)
	if err != nil || serverHello.Type != "SERVER_HELLO" {
		log.Fatalf("Error at step 2 (ServerHello): %v", err)
	}
	serverRandom, err := hex.DecodeString(serverHello.Random)
	if err != nil {
		log.Fatalf("Invalid ServerRandom: %v", err)
	}
	fmt.Printf("[Step 2] Received ServerHello: \"%s\" | ServerRandom: %s...\n",
		serverHello.Message, serverHello.Random[:16])

	block, _ := pem.Decode([]byte(serverHello.Certificate))
	if block == nil {
		log.Fatal("Failed to decode server PEM certificate")
	}
	serverCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatalf("Failed to parse X.509 certificate: %v", err)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:     roots,
		DNSName:   "localhost",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := serverCert.Verify(verifyOpts); err != nil {
		log.Fatalf("[Step 3] ERROR verifying server certificate: %v", err)
	}

	serverPubKey, ok := serverCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		log.Fatal("Certificate does not contain an RSA public key")
	}
	fmt.Printf("[Step 3] Authentication succeeded! Certificate verified by CA:\n")
	fmt.Printf("         Subject: %s | Issuer: %s\n",
		serverCert.Subject.CommonName, serverCert.Issuer.CommonName)

	premasterSecret := make([]byte, 48)
	if _, err := rand.Read(premasterSecret); err != nil {
		log.Fatalf("Failed to generate Premaster: %v", err)
	}

	encryptedPremaster, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, serverPubKey, premasterSecret, nil)
	if err != nil {
		log.Fatalf("Failed to encrypt Premaster: %v", err)
	}

	if err := sendPacket(conn, HandshakePacket{
		Type:    "CLIENT_KEY_EXCHANGE",
		Payload: base64.StdEncoding.EncodeToString(encryptedPremaster),
	}); err != nil {
		log.Fatalf("Failed to send Premaster: %v", err)
	}
	fmt.Printf("[Step 4] Generated and encrypted Premaster Secret (%d bytes): %x...\n",
		len(premasterSecret), premasterSecret[:8])

	sessionKey := deriveSessionKey(clientRandom, serverRandom, premasterSecret)
	fmt.Printf("[Step 5] Derived session key (AES-256): %x...\n", sessionKey[:8])

	encryptedClientReady, err := encryptAESGCM(sessionKey, []byte("ready"))
	if err != nil {
		log.Fatalf("Failed to encrypt ClientFinished: %v", err)
	}
	if err := sendPacket(conn, HandshakePacket{
		Type:    "CLIENT_FINISHED",
		Payload: encryptedClientReady,
	}); err != nil {
		log.Fatalf("Failed to send ClientFinished: %v", err)
	}
	fmt.Println("[Step 6] Client sent encrypted confirmation: \"ready\"")

	serverFinished, err := readPacket(reader)
	if err != nil || serverFinished.Type != "SERVER_FINISHED" {
		log.Fatalf("Failed to receive ServerFinished: %v", err)
	}
	decryptedServerReady, err := decryptAESGCM(sessionKey, serverFinished.Payload)
	if err != nil || string(decryptedServerReady) != "ready" {
		log.Fatalf("Server readiness verification failed: %v", err)
	}
	fmt.Printf("[Step 6] Server confirmed readiness (decrypted): \"%s\"\n", string(decryptedServerReady))

	fmt.Println("[Step 7] TLS handshake completed! Secure channel (AES-256-GCM) established.")
	fmt.Println("-------------------------------------------------------------------")
	fmt.Println("Enter messages to send to the server.")
	fmt.Println("Commands: /file <file_path> — send a text file | exit — quit")

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("\nClient > ")
		if !scanner.Scan() {
			break
		}
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}

		var messageToSend string
		if strings.HasPrefix(input, "/file ") {
			filePath := strings.TrimSpace(strings.TrimPrefix(input, "/file "))
			content, err := os.ReadFile(filePath)
			if err != nil {
				fmt.Printf("[File error] Failed to read \"%s\": %v\n", filePath, err)
				continue
			}
			messageToSend = fmt.Sprintf("[File: %s]\n%s", filePath, string(content))
		} else {
			messageToSend = input
		}

		encryptedPayload, err := encryptAESGCM(sessionKey, []byte(messageToSend))
		if err != nil {
			log.Printf("Encryption error: %v", err)
			continue
		}

		if err := sendPacket(conn, HandshakePacket{
			Type:    "SECURE_DATA",
			Payload: encryptedPayload,
		}); err != nil {
			log.Fatalf("Failed to send data: %v", err)
		}
		fmt.Printf("  [Ciphertext sent]: %s...\n", truncate(encryptedPayload, 44))

		ackPkt, err := readPacket(reader)
		if err != nil {
			log.Fatalf("Connection to server lost: %v", err)
		}
		if ackPkt.Type == "SERVER_ACK" {
			ackPlain, err := decryptAESGCM(sessionKey, ackPkt.Payload)
			if err != nil {
				log.Printf("Failed to decrypt server response: %v", err)
			} else {
				fmt.Printf("  [Server notification]: %s\n", string(ackPlain))
			}
		}

		if strings.ToLower(input) == "exit" {
			break
		}
	}
}

func deriveSessionKey(clientRandom, serverRandom, premaster []byte) []byte {
	mac := hmac.New(sha256.New, premaster)
	mac.Write([]byte("tls-session-key"))
	mac.Write(clientRandom)
	mac.Write(serverRandom)
	return mac.Sum(nil)
}

func encryptAESGCM(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptAESGCM(key []byte, encodedCiphertext string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encodedCiphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func sendPacket(conn net.Conn, pkt HandshakePacket) error {
	data, err := json.Marshal(pkt)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(data, '\n'))
	return err
}

func readPacket(reader *bufio.Reader) (HandshakePacket, error) {
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return HandshakePacket{}, err
	}
	var pkt HandshakePacket
	err = json.Unmarshal(line, &pkt)
	return pkt, err
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}