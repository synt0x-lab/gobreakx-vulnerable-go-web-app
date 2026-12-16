// Package mail sends the application's e-mail through a job, so that a slow
// or unavailable mail server never blocks a request.
package mail

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"
)

// Kind is the job kind of an outgoing message.
const Kind = "mail"

// Message is an outgoing plain-text e-mail.
type Message struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// Sender delivers a message.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Job returns the job handler that delivers queued messages with s.
func Job(s Sender) func(context.Context, json.RawMessage) error {
	return func(ctx context.Context, payload json.RawMessage) error {
		var m Message
		if err := json.Unmarshal(payload, &m); err != nil {
			return err
		}
		return s.Send(ctx, m)
	}
}

// SMTP sends through an SMTP server without authentication (the local
// mail catcher of the development environment).
type SMTP struct {
	Addr string
	From string
}

// Send implements Sender.
func (s SMTP) Send(_ context.Context, m Message) error {
	if strings.ContainsAny(m.To+m.Subject, "\r\n") {
		return fmt.Errorf("mail: header value contains a line break")
	}
	msg := "From: " + s.From + "\r\nTo: " + m.To + "\r\nSubject: " + m.Subject +
		"\r\nDate: " + time.Now().UTC().Format(time.RFC1123Z) +
		"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + strings.ReplaceAll(m.Body, "\n", "\r\n")
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return fmt.Errorf("mail: sender: %w", err)
	}
	return smtp.SendMail(s.Addr, nil, from.Address, []string{m.To}, []byte(msg))
}

// Log writes messages to the log instead of sending them.
type Log struct{}

// Send implements Sender.
func (Log) Send(ctx context.Context, m Message) error {
	slog.InfoContext(ctx, "mail (not sent, no SMTP server configured)", "to", m.To, "subject", m.Subject)
	return nil
}

// Memory keeps messages in memory, for tests.
type Memory struct {
	mu   sync.Mutex
	msgs []Message
}

// Send implements Sender.
func (s *Memory) Send(_ context.Context, m Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs = append(s.msgs, m)
	return nil
}

// Messages returns the messages sent so far.
func (s *Memory) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}
