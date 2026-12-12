package lib

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func signedInBrowser(t *testing.T) *browser {
	t.Helper()
	b := adminTest(t)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	b.expect(t, "/admin", nil, 200)
	return b
}

func TestRuleLookupPrivacy(t *testing.T) {
	b := signedInBrowser(t)
	const domain = "sensitive.example"
	page := b.expect(t, "/admin/rules?domain="+domain, nil, 200)
	if strings.Contains(page, domain) || !strings.Contains(page, `action="/admin/rules" method="post"`) {
		t.Fatal("lookup accepted a URL parameter or GET form")
	}
	form := url.Values{"domain": {domain}}
	b.origin = "https://invalid.test"
	b.expect(t, "/admin/rules", form, 403)
	b.origin = testOrigin
	csrf := b.csrf
	b.csrf = "bad"
	b.expect(t, "/admin/rules", form, 403)
	b.csrf = csrf
	w := b.request("/admin/rules", form)
	if w.Code != 200 || !strings.Contains(w.Body.String(), domain) || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("lookup should stay on a private result page")
	}
	if b.dash.proxy.stats.snapshot().RequestsTotal != 0 {
		t.Fatal("lookup generated DNS traffic")
	}
}

func TestDeliberateGlobalRule(t *testing.T) {
	b := signedInBrowser(t)
	m := b.dash.proxy.manager.Load()
	page := b.expect(t, "/admin/rules", nil, 200)
	for _, want := range []string{`name="decision" required`, `<option value="">Choose action`, `name="ttl" value="15m"`, "Applies to all clients"} {
		if !strings.Contains(page, want) {
			t.Fatal(want)
		}
	}
	form := url.Values{"revision": {fmt.Sprint(m.Settings().Revision)}, "action": {"save-rule"}, "domain": {"intent.test"}, "scope": {"exact"}, "ttl": {"15m"}}
	b.expect(t, "/admin/edit", form, 422)
	form.Set("action", "allow")
	b.expect(t, "/admin/edit", form, 400)
	form.Set("action", "save-rule")
	form.Set("decision", "allow")
	form.Set("ttl", "")
	b.expect(t, "/admin/edit", form, 422)
	if len(m.Rules()) != 0 {
		t.Fatal("implicit choice changed policy")
	}
	form.Set("ttl", "15m")
	start := time.Now().Unix()
	b.expect(t, "/admin/edit", form, 303)
	original := m.Rules()[0]
	if original.Expires < start+900 || original.Expires > time.Now().Unix()+900 {
		t.Fatal("wrong duration", original)
	}
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("permanent", "yes")
	b.expect(t, "/admin/edit", form, 303)
	if m.Rules()[0].Expires != 0 || !strings.Contains(b.expect(t, "/admin/rules", nil, 200), "Undo last change") {
		t.Fatal("permanent choice or undo missing")
	}
	undo := url.Values{"action": {"undo-rule"}, "revision": {fmt.Sprint(m.Settings().Revision)}}
	b.expect(t, "/admin/edit", undo, 303)
	if m.Rules()[0] != original {
		t.Fatal("undo changed original expiry")
	}
	b.expect(t, "/admin/edit", undo, 409)
}

func TestRuleUndoScope(t *testing.T) {
	b := signedInBrowser(t)
	m := b.dash.proxy.manager.Load()
	form := url.Values{"revision": {fmt.Sprint(m.Settings().Revision)}, "action": {"save-rule"}, "decision": {"deny"}, "domain": {"block.test"}, "scope": {"suffix"}, "ttl": {"1h"}}
	b.expect(t, "/admin/edit", form, 303)
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("action", "undo-rule")
	other := &browser{dash: b.dash, ip: b.ip, origin: b.origin}
	other.expect(t, "/admin", nil, 200)
	other.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	other.expect(t, "/admin/rules", nil, 200)
	other.expect(t, "/admin/edit", form, 409)
	b.expect(t, "/admin/edit", form, 303)
	if len(m.Rules()) != 0 {
		t.Fatal("new rule survived undo")
	}
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("action", "save-rule")
	b.expect(t, "/admin/edit", form, 303)
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("action", "undo-rule")
	if _, err := m.Execute(t.Context(), []string{"deny", "other.test", "exact"}); err != nil {
		t.Fatal(err)
	}
	b.expect(t, "/admin/edit", form, 409)
	if len(m.Rules()) != 2 {
		t.Fatal("stale undo changed policy")
	}
}

func TestProfileDraftConflict(t *testing.T) {
	b := signedInBrowser(t)
	m := b.dash.proxy.manager.Load()
	const draft = "profiles: [{id: work}]\nassignments: []"
	form := url.Values{"revision": {fmt.Sprint(m.Settings().Revision)}, "action": {"preview"}, "document": {draft}}
	page := b.expect(t, "/admin/profiles", form, 200)
	checksum := regexp.MustCompile(`name="checksum" value="([a-f0-9]+)"`)
	v, err := m.PreviewProfiles("profiles: [{id: family}]\nassignments: []")
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); err != nil {
		t.Fatal(err)
	}
	form.Set("action", "apply")
	form.Set("checksum", checksum.FindStringSubmatch(page)[1])
	for _, action := range []string{"apply", "preview", "revise"} {
		form.Set("action", action)
		body := b.expect(t, "/admin/profiles", form, 409)
		for _, text := range []string{"Review again", draft, "id: family", fmt.Sprintf(`name="revision" value="%d"`, m.Settings().Revision)} {
			if !strings.Contains(body, text) {
				t.Fatal("missing recovery content", text)
			}
		}
		if checksum.MatchString(body) || m.Snapshot().Profiles().Profiles[0].ID != "family" {
			t.Fatal("reused a stale approval")
		}
	}
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("action", "apply")
	b.expect(t, "/admin/profiles", form, 409)
	form.Set("action", "preview")
	page = b.expect(t, "/admin/profiles", form, 200)
	form.Set("checksum", checksum.FindStringSubmatch(page)[1])
	form.Set("action", "apply")
	b.expect(t, "/admin/profiles", form, 303)
	if m.Snapshot().Profiles().Profiles[0].ID != "work" {
		t.Fatal("recovery failed")
	}
}
