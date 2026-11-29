package sqlitestore

import (
	"errors"
	"strings"
	"unicode/utf8"
)

var (
	// ErrNotOneStatement is SQL given to a native Tx that is not exactly
	// one statement; nothing of it was sent.
	ErrNotOneStatement = errors.New("keywire: sqlitestore takes exactly one SQL statement per call")
	// ErrStatementRefused is a statement a native Tx does not run:
	// transaction control, PRAGMA, ATTACH, DETACH, VACUUM, CREATE TRIGGER
	// and the like.
	ErrStatementRefused = errors.New("keywire: sqlitestore refuses this SQL statement in a native transaction")
)

// allowed are the first keywords a native statement may have.
var allowed = map[string]bool{
	"SELECT": true, "VALUES": true, "WITH": true, "INSERT": true, "REPLACE": true,
	"UPDATE": true, "DELETE": true, "CREATE": true, "DROP": true, "ALTER": true,
}

// checkStatement checks that query is one statement, optionally ended by
// one ';' followed only by whitespace and comments, whose first keyword is
// allowed. A ';' inside a comment, a string, a quoted identifier or a blob
// literal does not end the statement; text that cannot be closed is
// refused. Only the first word, and the second and third of a CREATE, are
// read as keywords: a CREATE [TEMP|TEMPORARY] TRIGGER is refused, since its
// body holds statements of its own (create triggers on the database
// itself, outside a native transaction), so every other ';' outside
// quotes ends the statement.
func checkStatement(query string) error {
	l := lexer{s: query}
	var words []string // the first three words, upper case
	n := 0             // tokens before the end
	ended := false
	for {
		tok, err := l.next()
		if err != nil {
			return err
		}
		if tok.kind == tokEOF {
			break
		}
		if ended {
			return ErrNotOneStatement
		}
		if tok.kind == tokSemicolon {
			if n == 0 {
				return ErrNotOneStatement
			}
			ended = true
			continue
		}
		if n == 0 && tok.kind != tokWord {
			return ErrStatementRefused
		}
		if tok.kind == tokWord && len(words) == n && n < 3 {
			words = append(words, strings.ToUpper(tok.text))
		}
		n++
	}
	if n == 0 {
		return ErrNotOneStatement
	}
	if !allowed[words[0]] {
		return ErrStatementRefused
	}
	if words[0] == "CREATE" && len(words) > 1 {
		w := words[1]
		if (w == "TEMP" || w == "TEMPORARY") && len(words) > 2 {
			w = words[2]
		}
		if w == "TRIGGER" {
			return ErrStatementRefused
		}
	}
	return nil
}

type tokKind int

const (
	tokEOF tokKind = iota
	tokWord
	tokSemicolon
	tokOther // a literal, a quoted identifier, an operator
)

type token struct {
	kind tokKind
	text string
}

// lexer splits SQL into the tokens checkStatement needs, skipping
// whitespace and comments.
type lexer struct {
	s string
	i int
}

func (l *lexer) next() (token, error) {
	for l.i < len(l.s) {
		c := l.s[l.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			l.i++
		case c == '-' && l.peek(1) == '-':
			end := strings.IndexByte(l.s[l.i:], '\n')
			if end < 0 {
				l.i = len(l.s)
			} else {
				l.i += end + 1
			}
		case c == '/' && l.peek(1) == '*':
			end := strings.Index(l.s[l.i+2:], "*/")
			if end < 0 {
				return token{}, ErrNotOneStatement
			}
			l.i += 2 + end + 2
		case c == ';':
			l.i++
			return token{kind: tokSemicolon}, nil
		case c == '\'':
			return l.quoted('\'')
		case c == '"':
			return l.quoted('"')
		case c == '`':
			return l.quoted('`')
		case c == '[':
			end := strings.IndexByte(l.s[l.i+1:], ']')
			if end < 0 {
				return token{}, ErrNotOneStatement
			}
			l.i += 1 + end + 1
			return token{kind: tokOther}, nil
		case (c == 'x' || c == 'X') && l.peek(1) == '\'':
			l.i++
			return l.quoted('\'')
		case wordByte(c) || c >= utf8.RuneSelf:
			start := l.i
			for l.i < len(l.s) && (wordByte(l.s[l.i]) || l.s[l.i] >= utf8.RuneSelf) {
				l.i++
			}
			return token{kind: tokWord, text: l.s[start:l.i]}, nil
		default:
			l.i++
			return token{kind: tokOther}, nil
		}
	}
	return token{kind: tokEOF}, nil
}

func (l *lexer) peek(n int) byte {
	if l.i+n < len(l.s) {
		return l.s[l.i+n]
	}
	return 0
}

// quoted skips a literal or identifier quoted by q, where a doubled q
// stands for itself.
func (l *lexer) quoted(q byte) (token, error) {
	for j := l.i + 1; j < len(l.s); j++ {
		if l.s[j] != q {
			continue
		}
		if j+1 < len(l.s) && l.s[j+1] == q {
			j++
			continue
		}
		l.i = j + 1
		return token{kind: tokOther}, nil
	}
	return token{}, ErrNotOneStatement
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}
