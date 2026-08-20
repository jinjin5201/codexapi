package admin

import "testing"

func TestSub2APIAccountToImportTokenAcceptsGPTSessionAliases(t *testing.T) {
	account := sub2apiAccountInternal{
		Name: "session-account",
		Credentials: map[string]interface{}{
			"refreshToken": "rt-test",
			"accessToken":  "at-test",
			"idToken":      "id-test",
			"account":      map[string]interface{}{"id": "acct-test"},
			"user":         map[string]interface{}{"email": "user@example.test"},
			"planType":     "team",
			"expires":      float64(1788012716),
		},
	}

	tok, ok := sub2apiAccountToImportToken(account)
	if !ok {
		t.Fatal("sub2apiAccountToImportToken returned !ok")
	}
	if tok.refreshToken != "rt-test" || tok.accessToken != "at-test" || tok.idToken != "id-test" {
		t.Fatalf("tokens not preserved: refresh=%q access=%q id=%q", tok.refreshToken, tok.accessToken, tok.idToken)
	}
	if tok.accountID != "acct-test" || tok.email != "user@example.test" || tok.planType != "team" {
		t.Fatalf("identity not normalized: account=%q email=%q plan=%q", tok.accountID, tok.email, tok.planType)
	}
	if tok.expiresAt != "1788012716" {
		t.Fatalf("expires=%q, want exact Unix timestamp", tok.expiresAt)
	}
}

func TestSub2APIAccountToImportTokenKeepsSessionTokenDistinct(t *testing.T) {
	account := sub2apiAccountInternal{Credentials: map[string]interface{}{
		"sessionToken": "session-test",
		"access_token": "access-test",
	}}

	tok, ok := sub2apiAccountToImportToken(account)
	if !ok {
		t.Fatal("sub2apiAccountToImportToken returned !ok")
	}
	if tok.sessionToken != "session-test" || tok.accessToken != "access-test" {
		t.Fatalf("session/access fields were not kept distinct: session=%q access=%q", tok.sessionToken, tok.accessToken)
	}
	if tok.refreshToken != "" {
		t.Fatalf("session token was incorrectly promoted to refresh token: %q", tok.refreshToken)
	}
}
