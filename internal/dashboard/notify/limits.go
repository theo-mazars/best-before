package notify

import "errors"

// How much of a message is sent. Mail servers and services refuse messages
// that are too large, and one server's text must never cost the others their
// alerts: what is left out is on the dashboard.
const (
	maxTitle   = 200
	maxSummary = 1000
	maxLabel   = 200 // titles of sections, groups and items, and where they are
	maxDetail  = 300
	maxURL     = 1000
	// MaxItems is how many items a group, usually a server, lists.
	MaxItems = 50
)

// ErrUnreachable means that a channel could not be asked at all, as opposed
// to refusing a message.
var ErrUnreachable = errors.New("cannot reach the service")

// Limited returns the message with its texts and lists cut to what channels
// accept.
func (m *Message) Limited() *Message {
	out := *m
	out.Title = Cut(m.Title, maxTitle)
	out.Summary = Cut(m.Summary, maxSummary)
	out.Sections = make([]Section, len(m.Sections))
	for i, s := range m.Sections {
		s.Title, s.Note = Cut(s.Title, maxLabel), Cut(s.Note, maxDetail)
		groups := make([]Group, len(s.Groups))
		for j, g := range s.Groups {
			g.Title, g.Note = Cut(g.Title, maxLabel), Cut(g.Note, maxDetail)
			if n := len(g.Items); n > MaxItems {
				g.Items, g.More = g.Items[:MaxItems], g.More+n-MaxItems
			}
			items := make([]Item, len(g.Items))
			for k, it := range g.Items {
				it.Title, it.Where = Cut(it.Title, maxLabel), Cut(it.Where, maxLabel)
				it.Detail, it.Note = Cut(it.Detail, maxDetail), Cut(it.Note, maxDetail)
				if len(it.URL) > maxURL {
					it.URL = ""
				}
				items[k] = it
			}
			g.Items = items
			groups[j] = g
		}
		s.Groups = groups
		out.Sections[i] = s
	}
	return &out
}

// Cut shortens s to n characters, with an ellipsis.
func Cut(s string, n int) string {
	if len(s) <= n { // no more characters than bytes
		return s
	}
	count, last := 0, 0
	for i := range s {
		if count == n-1 {
			last = i
		}
		if count++; count > n {
			return s[:last] + "…"
		}
	}
	return s
}
