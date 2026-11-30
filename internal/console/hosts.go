package console

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/litelogin/litelogin/internal/admin"
	"github.com/litelogin/litelogin/internal/store"
)

// Login host pages. Each host has tabs, every one a page of its own:
//
//	/hosts/{host}            Sign-in options: registration, passkeys, identity providers
//	/hosts/{host}/sessions   Sessions: how long sign-ins last
//	/hosts/{host}/apps       Applications on the host
//	/hosts/{host}/endpoints  Endpoints, and a custom host's DNS
//	/hosts/{host}/danger     Danger zone: removing a custom host
//
// Custom hosts are added at /orgs/{org}/hosts/new. While one is pending
// (waiting for DNS and its certificate) or being removed, its page shows
// a status box that htmx polls.

var hostTabs = []clientTab{
	{"", "Sign-in options"}, {"sessions", "Sessions"}, {"apps", "Applications"},
	{"endpoints", "Endpoints"}, {"danger", "Danger zone"},
}

func validHostTab(slug string) bool {
	return slices.ContainsFunc(hostTabs, func(t clientTab) bool { return t.Slug == slug })
}

// hostView is what the login host pages show.
type hostView struct {
	*admin.Host
	Org  *admin.Org
	Pool *admin.Pool
	Tab  string
	Tabs []clientTab

	// Sign-in options: the pool's identity providers, those the host
	// shows first, in order.
	IDPs []idpChoice
	// Applications: those on the host, and the org's others in its pool.
	Clients, AddableClients []admin.Client

	Form    hostForm
	Changes []fieldChange
	// Blocked says why the host can't be removed, if it can't.
	Blocked string
	// Confirm opens the remove dialog.
	Confirm string
	// Polled: the status box is htmx's poll, which says how the work
	// ended once it has.
	Polled bool
}

// idpChoice is one of the pool's identity providers, and whether the
// host's sign-in page shows it.
type idpChoice struct {
	ID, Name, Type string
	On             bool
}

// hostForm is a host's settings as the forms show and send them.
// Lifetimes are text, so what an admin typed comes back as typed.
type hostForm struct {
	Registration, Passkeys     bool
	IDPs                       []string
	SessionTTL, SessionIdleTTL string
	Version                    int64
}

func formFromHost(h *admin.Host) hostForm {
	return hostForm{Registration: h.RegistrationEnabled, Passkeys: h.PasskeysEnabled, IDPs: h.IDPs,
		SessionTTL: strconv.FormatInt(h.SessionTTL, 10), SessionIdleTTL: strconv.FormatInt(h.SessionIdleTTL, 10),
		Version: h.Version}
}

// loadHost reads what a host's tab shows.
func (s *Server) loadHost(ctx context.Context, p admin.Principal, name, tab string) (*hostView, error) {
	h, err := s.Service.GetHost(ctx, p, name)
	if err != nil {
		return nil, err
	}
	org, err := s.Service.GetOrg(ctx, p, h.OrgID)
	if err != nil {
		return nil, err
	}
	pool, err := s.Service.GetPool(ctx, p, h.UserPoolID)
	if err != nil {
		return nil, err
	}
	hv := &hostView{Host: h, Org: org, Pool: pool, Tab: tab, Tabs: hostTabs, Form: formFromHost(h)}
	switch tab {
	case "":
		idps, err := s.Service.ListIDPs(ctx, p, pool.ID)
		if err != nil {
			return nil, err
		}
		hv.IDPs = idpChoices(h.IDPs, idps)
	case "apps", "danger":
		if hv.Clients, err = s.Service.ListHostClients(ctx, p, name); err != nil {
			return nil, err
		}
		if tab == "apps" {
			all, err := s.Service.ListClients(ctx, p, org.ID)
			if err != nil {
				return nil, err
			}
			for _, c := range all {
				on := slices.ContainsFunc(hv.Clients, func(x admin.Client) bool { return x.ID == c.ID })
				if !on && c.UserPoolID == pool.ID {
					hv.AddableClients = append(hv.AddableClients, c)
				}
			}
		}
		switch {
		case h.Type != store.HostTypeCustom:
			hv.Blocked = "An org's default login host can't be removed."
		case len(hv.Clients) == 1:
			hv.Blocked = "1 application is on this host. Remove it from the host first, on the Applications tab."
		case len(hv.Clients) > 1:
			hv.Blocked = strconv.Itoa(len(hv.Clients)) + " applications are on this host. Remove them from the host first, on the Applications tab."
		}
	}
	return hv, nil
}

// idpChoices lists a pool's identity providers: those the host shows
// first, in its order, then the others.
func idpChoices(shown []string, idps []admin.IDP) []idpChoice {
	var out []idpChoice
	for _, id := range shown {
		if k := slices.IndexFunc(idps, func(x admin.IDP) bool { return x.ID == id }); k >= 0 {
			out = append(out, idpChoice{ID: id, Name: idps[k].Name, Type: idps[k].Type, On: true})
		}
	}
	for _, x := range idps {
		if !slices.Contains(shown, x.ID) {
			out = append(out, idpChoice{ID: x.ID, Name: x.Name, Type: x.Type})
		}
	}
	return out
}

// hostPage shows one of a host's tabs.
func (s *Server) hostPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	tab := r.PathValue("tab")
	if !validHostTab(tab) {
		s.notFound(w, r, v)
		return
	}
	hv, err := s.loadHost(r.Context(), v.principal(), r.PathValue("host"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	q := r.URL.Query()
	if q.Get("confirm") == "remove" && tab == "danger" && hv.Blocked == "" && hv.Status != store.HostRemoving {
		hv.Confirm = "remove"
	}
	// Notices are fixed text: a link can't make the page say anything
	// else.
	d := pageData{Notice: map[string]string{
		"added": "The login host was added. Point its DNS at LiteLogin: see Endpoints.",
		"saved": "Saved.",
	}[q.Get("done")]}
	s.renderHost(w, r, v, http.StatusOK, hv, d)
}

func (s *Server) renderHost(w http.ResponseWriter, r *http.Request, v *viewer, status int, hv *hostView, d pageData) {
	d.Title, d.HostPage, d.Org = hv.Host.Host, hv, hv.Org
	for _, t := range hostTabs {
		if t.Slug == hv.Tab && t.Slug != "" {
			d.Title += " · " + t.Name
		}
	}
	s.render(w, r, v, status, "host", d)
}

// hostMessage shows a host's tab again, with what's wrong.
func (s *Server) hostMessage(w http.ResponseWriter, r *http.Request, v *viewer, tab, msg string, keep func(*hostView)) {
	hv, err := s.loadHost(r.Context(), v.principal(), r.PathValue("host"), tab)
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	if keep != nil {
		keep(hv)
	}
	s.renderHost(w, r, v, http.StatusUnprocessableEntity, hv, pageData{Error: msg})
}

// failHost shows a host's tab again with what went wrong, or an error
// page for a failure on our side.
func (s *Server) failHost(w http.ResponseWriter, r *http.Request, v *viewer, tab string, err error, keep func(*hostView)) {
	ae := admin.AsError(err)
	if ae.Status >= 500 && ae.Status != http.StatusNotImplemented {
		s.fail(w, r, v, err)
		return
	}
	msg := sentence(ae.Message)
	if ae.Code == "version_mismatch" {
		msg = "Another admin changed this login host since you opened the page, so nothing was changed. Check it and try again."
	}
	s.hostMessage(w, r, v, tab, msg, keep)
}

// saveHost saves the Sign-in options or Sessions tab. Only that tab's
// settings are sent, so a save leaves the other's as they are.
func (s *Server) saveHost(tab string) func(http.ResponseWriter, *http.Request, *viewer) {
	return func(w http.ResponseWriter, r *http.Request, v *viewer) {
		name := r.PathValue("host")
		var f hostForm
		f.Version, _ = strconv.ParseInt(r.PostFormValue("version"), 10, 64)
		var in admin.HostSettingsInput
		msg := ""
		if tab == "" {
			f.Registration = r.PostFormValue("registration") == "on"
			f.Passkeys = r.PostFormValue("passkeys") == "on"
			f.IDPs = r.PostForm["idp"]
			if f.IDPs == nil {
				f.IDPs = []string{}
			}
			in.RegistrationEnabled, in.PasskeysEnabled, in.IDPs = &f.Registration, &f.Passkeys, &f.IDPs
		} else {
			f.SessionTTL = strings.TrimSpace(r.PostFormValue("session_ttl"))
			f.SessionIdleTTL = strings.TrimSpace(r.PostFormValue("session_idle_ttl"))
			ttl, err1 := strconv.ParseInt(f.SessionTTL, 10, 64)
			idle, err2 := strconv.ParseInt(f.SessionIdleTTL, 10, 64)
			switch {
			case err1 != nil:
				msg = "Session lifetime must be a whole number of seconds."
			case err2 != nil:
				msg = "Idle timeout must be a whole number of seconds."
			}
			in.SessionTTL, in.SessionIdleTTL = &ttl, &idle
		}
		keep := func(hv *hostView) {
			saved := hv.Form
			merged := saved
			if tab == "" {
				merged.Registration, merged.Passkeys, merged.IDPs = f.Registration, f.Passkeys, f.IDPs
				for i := range hv.IDPs {
					hv.IDPs[i].On = slices.Contains(f.IDPs, hv.IDPs[i].ID)
				}
			} else {
				merged.SessionTTL, merged.SessionIdleTTL = f.SessionTTL, f.SessionIdleTTL
			}
			if f.Version != saved.Version {
				// The form now carries the current version, so saving
				// again replaces their change on purpose.
				hv.Changes = hostChanges(tab, merged, saved)
			} else {
				merged.Version = f.Version
			}
			hv.Form = merged
		}
		if msg != "" {
			s.hostMessage(w, r, v, tab, msg, keep)
			return
		}
		if _, err := s.Service.UpdateHost(r.Context(), v.principal(), name, f.Version, in); err != nil {
			s.failHost(w, r, v, tab, err, keep)
			return
		}
		path := "/hosts/" + name
		if tab != "" {
			path += "/" + tab
		}
		seeOther(w, r, path+"?done=saved")
	}
}

// hostChanges lists the settings of a tab where the saved host differs
// from what the admin sent.
func hostChanges(tab string, sent, saved hostForm) []fieldChange {
	yes := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	var fields []struct{ label, a, b string }
	if tab == "" {
		fields = []struct{ label, a, b string }{
			{"Registration", yes(sent.Registration), yes(saved.Registration)},
			{"Passkeys", yes(sent.Passkeys), yes(saved.Passkeys)},
			{"Identity providers", strings.Join(sent.IDPs, ", "), strings.Join(saved.IDPs, ", ")},
		}
	} else {
		fields = []struct{ label, a, b string }{
			{"Session lifetime", sent.SessionTTL, saved.SessionTTL},
			{"Idle timeout", sent.SessionIdleTTL, saved.SessionIdleTTL},
		}
	}
	var out []fieldChange
	for _, f := range fields {
		if f.a != f.b {
			now := f.b
			if now == "" {
				now = "(none)"
			}
			out = append(out, fieldChange{Label: f.label, Now: now})
		}
	}
	return out
}

// addHostClient puts one of the org's applications on the host.
func (s *Server) addHostClient(w http.ResponseWriter, r *http.Request, v *viewer) {
	name := r.PathValue("host")
	if _, err := s.Service.AddHostClient(r.Context(), v.principal(), name, r.PostFormValue("client")); err != nil {
		s.failHost(w, r, v, "apps", err, nil)
		return
	}
	seeOther(w, r, "/hosts/"+name+"/apps")
}

// removeHostClient takes an application off the host. An application's
// last host can't be removed: the service says so.
func (s *Server) removeHostClient(w http.ResponseWriter, r *http.Request, v *viewer) {
	name := r.PathValue("host")
	if err := s.Service.RemoveHostClient(r.Context(), v.principal(), name, r.PostFormValue("client")); err != nil {
		s.failHost(w, r, v, "apps", err, nil)
		return
	}
	seeOther(w, r, "/hosts/"+name+"/apps")
}

// removeHost removes a custom host once its name is typed. It stops
// serving at once; the Worker removes it in the background.
func (s *Server) removeHost(w http.ResponseWriter, r *http.Request, v *viewer) {
	name := r.PathValue("host")
	if strings.TrimSpace(strings.ToLower(r.PostFormValue("confirm_host"))) != name {
		s.hostMessage(w, r, v, "danger", "Type the host's name exactly to remove it.", func(hv *hostView) {
			if hv.Blocked == "" {
				hv.Confirm = "remove"
			}
		})
		return
	}
	if _, err := s.Service.RemoveHost(r.Context(), v.principal(), name); err != nil {
		s.failHost(w, r, v, "danger", err, nil)
		return
	}
	seeOther(w, r, "/hosts/"+name+"/danger")
}

// hostStatus is the status box of a host that's pending or being
// removed, which htmx polls every few seconds. Once the work is done, the
// box says how it ended and stops polling.
func (s *Server) hostStatus(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p := r.Context(), v.principal()
	d := pageData{}
	h, err := s.Service.GetHost(ctx, p, r.PathValue("host"))
	switch {
	case err == nil:
		d.HostPage = &hostView{Host: h, Polled: true}
	case admin.AsError(err).Status == http.StatusNotFound:
		// Gone. The org's link comes from the org itself, not the query.
		if org, oerr := s.Service.GetOrg(ctx, p, r.URL.Query().Get("org")); oerr == nil {
			d.Org = org
		}
	default:
		s.fail(w, r, v, err)
		return
	}
	s.renderBlock(w, r, v, http.StatusOK, "host", "host-status", d)
}

// newHostPage is the form to add a custom login host to an org.
func (s *Server) newHostPage(w http.ResponseWriter, r *http.Request, v *viewer) {
	d, err := s.newHostData(r.Context(), v.principal(), r.PathValue("org"))
	if err != nil {
		s.fail(w, r, v, err)
		return
	}
	s.render(w, r, v, http.StatusOK, "host_new", d)
}

func (s *Server) newHostData(ctx context.Context, p admin.Principal, orgID string) (pageData, error) {
	org, err := s.Service.GetOrg(ctx, p, orgID)
	if err != nil {
		return pageData{}, err
	}
	pools, err := s.Service.ListPools(ctx, p, orgID)
	if err != nil {
		return pageData{}, err
	}
	active := pools[:0]
	for _, pl := range pools {
		if pl.Status == store.PoolActive {
			active = append(active, pl)
		}
	}
	return pageData{Title: "Add a login host · " + org.Name, Org: org, Pools: active,
		NewHost: &newHost{Supported: s.Service.CustomHostTarget != "", Domain: s.Service.DefaultHostDomain}}, nil
}

// newHost is the form to add a custom login host, as sent.
type newHost struct {
	Host, Pool string
	// Supported: the deployment serves custom hosts. Domain is the
	// default hosts' domain, which a custom host can't be under.
	Supported bool
	Domain    string
}

// createHost adds a custom login host. It starts pending, until its DNS
// points at LiteLogin and its certificate is issued.
func (s *Server) createHost(w http.ResponseWriter, r *http.Request, v *viewer) {
	ctx, p, orgID := r.Context(), v.principal(), r.PathValue("org")
	host, pool := strings.TrimSpace(r.PostFormValue("host")), r.PostFormValue("pool")
	h, err := s.Service.AddHost(ctx, p, orgID, admin.AddHostInput{Host: host, UserPoolID: &pool})
	if err != nil {
		ae := admin.AsError(err)
		if ae.Status == http.StatusNotFound || ae.Status >= 500 && ae.Status != http.StatusNotImplemented {
			s.fail(w, r, v, err)
			return
		}
		d, derr := s.newHostData(ctx, p, orgID)
		if derr != nil {
			s.fail(w, r, v, derr)
			return
		}
		d.NewHost.Host, d.NewHost.Pool, d.Error = host, pool, sentence(ae.Message)
		s.render(w, r, v, http.StatusUnprocessableEntity, "host_new", d)
		return
	}
	seeOther(w, r, "/hosts/"+url.PathEscape(h.Host)+"/endpoints?done=added")
}
