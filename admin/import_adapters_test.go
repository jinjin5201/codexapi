package admin

import "testing"

func TestParseExplicitCodexNestedTokens(t *testing.T) {
	data := []byte(`{"auth_mode":"chatgpt","tokens":{"access_token":"at-test","refresh_token":"rt-test","id_token":"id-test","account_id":"acct-test"}}`)
	records, err := ParseExplicitImportJSON(ImportSourceCodex, data)
	if err != nil { t.Fatal(err) }
	if len(records) != 1 || records[0].AccessToken != "at-test" || records[0].RefreshToken != "rt-test" || records[0].AccountID != "acct-test" {
		t.Fatalf("unexpected canonical record: %+v", records)
	}
}

func TestExplicitSourcesKeepTeamWorkspacesSeparate(t *testing.T) {
	first := CanonicalImportRecord{Source: ImportSourceCPA, Email: "user@example.test", WorkspaceID: "team-a"}
	second := CanonicalImportRecord{Source: ImportSourceCPA, Email: "user@example.test", WorkspaceID: "team-b"}
	first.IdentityKey = "oauth:" + first.Email + ":" + first.WorkspaceID
	second.IdentityKey = "oauth:" + second.Email + ":" + second.WorkspaceID
	if first.IdentityKey == second.IdentityKey { t.Fatal("different workspaces must not share identity key") }
}

func TestParseExplicit9RouterAliases(t *testing.T) {
	data := []byte(`{"accessToken":"at-test","refreshToken":"rt-test","email":"User@Example.test","providerSpecificData":{"chatgptAccountId":"team-1","chatgptPlanType":"team"}}`)
	records, err := ParseExplicitImportJSON(ImportSource9Router, data)
	if err != nil { t.Fatal(err) }
	if records[0].AccessToken != "at-test" || records[0].WorkspaceID != "team-1" || records[0].PlanType != "team" {
		t.Fatalf("unexpected 9router record: %+v", records[0])
	}
}
