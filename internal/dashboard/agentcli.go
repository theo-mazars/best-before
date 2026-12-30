package dashboard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/theo-mazars/best-before/internal/dashboard/notify"
	"github.com/theo-mazars/best-before/internal/dashboard/store"
)

// AgentCLI manages agents from the terminal, for when the web interface
// can't be reached.
type AgentCLI struct{ UserCLI }

func (c *AgentCLI) List(ctx context.Context) error {
	st, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	agents, err := st.Agents(ctx)
	if err != nil {
		return err
	}
	if len(agents) == 0 {
		fmt.Fprintln(c.Out, "No agents yet.")
		return nil
	}
	tw := tabwriter.NewWriter(c.Out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(tw, "ID\tHOSTNAME\tSTATUS\tLAST REPORT\tREFUSED")
	now := time.Now()
	for i := range agents {
		a := &agents[i]
		last, refused := "never", "-"
		if a.LastReportAt != nil {
			last = formatDate(a.LastReportAt)
		}
		if a.RefusedAt != nil {
			refused = formatDate(a.RefusedAt) + ": " + refusalText(a.RefusedReason)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.ID, notify.Clean(a.Hostname), agentStatus(a, now, c.Config.StaleAfter), last, refused)
	}
	return tw.Flush()
}

// Revoke revokes the agent with this ID, or with this hostname if only one
// has it.
func (c *AgentCLI) Revoke(ctx context.Context, name string, confirmed bool) error {
	if !confirmed {
		if err := c.needTerminal(); err != nil {
			return fmt.Errorf("%w, or pass --yes", err)
		}
	}
	st, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	agents, err := st.Agents(ctx)
	if err != nil {
		return err
	}
	var found []*store.Agent
	for i := range agents {
		a := &agents[i]
		if a.ID == name {
			found = []*store.Agent{a}
			break
		}
		if !a.Revoked() && strings.EqualFold(a.Hostname, name) {
			found = append(found, a)
		}
	}
	switch {
	case len(found) == 0:
		return fmt.Errorf("no active agent with ID or hostname %q", name)
	case len(found) > 1:
		return fmt.Errorf("%d agents have the hostname %q: use an ID from bestbefore agent list", len(found), name)
	case found[0].Revoked():
		return errors.New("this agent is already revoked")
	}
	a := found[0]
	host := notify.Clean(a.Hostname)
	if !confirmed {
		fmt.Fprintf(c.Out, "Type %s to revoke this agent: ", host)
		if !c.scan() || !strings.EqualFold(strings.TrimSpace(c.lines.Text()), host) {
			return errors.New("not confirmed; nothing was revoked")
		}
	}
	if err := st.RevokeAgent(ctx, a.ID, "", time.Now()); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s (%s) is revoked: its reports are now refused. To use it again, enrol it with a new code.\n", host, a.ID)
	return nil
}
