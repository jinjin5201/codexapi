package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// ImportSource is deliberately explicit: source formats are not interchangeable.
type ImportSource string

const (
	ImportSourceCPA          ImportSource = "cpa"
	ImportSourceSub2API      ImportSource = "sub2api"
	ImportSourceCockpit      ImportSource = "cockpit"
	ImportSource9Router      ImportSource = "9router"
	ImportSourceCodex        ImportSource = "codex"
	ImportSourceAxonHub      ImportSource = "axonhub"
	ImportSourceCodexManager ImportSource = "codex-manager"
)

// CanonicalImportRecord is the non-secret representation used by preview/reconcile.
// Credential values remain server-side and are never serialized in preview responses.
type CanonicalImportRecord struct {
	Source          ImportSource
	Name            string
	Email           string
	AccountID       string
	UserID          string
	WorkspaceID     string
	IdentityKey     string
	CredentialAlias string
	RefreshToken    string
	SessionToken    string
	AccessToken     string
	IDToken         string
	ExpiresAt       string
	PlanType        string
	Warnings        []string
}

func (r CanonicalImportRecord) HasCredential() bool {
	return r.RefreshToken != "" || r.SessionToken != "" || r.AccessToken != ""
}

// ParseExplicitImportJSON parses one explicitly selected source format.
func ParseExplicitImportJSON(source ImportSource, data []byte) ([]CanonicalImportRecord, error) {
	if strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("empty import payload")
	}
	var raw interface{}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid %s JSON: %w", source, err)
	}
	entries, err := explicitImportEntries(source, raw)
	if err != nil {
		return nil, err
	}
	out := make([]CanonicalImportRecord, 0, len(entries))
	for i, entry := range entries {
		tok, err := explicitEntryToken(source, entry)
		if err != nil {
			return nil, fmt.Errorf("%s record %d: %w", source, i+1, err)
		}
		record := canonicalImportRecordFromToken(source, tok)
		if !record.HasCredential() {
			return nil, fmt.Errorf("%s record %d has no usable credential", source, i+1)
		}
		out = append(out, record)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s payload contains no accounts", source)
	}
	return out, nil
}

func explicitImportEntries(source ImportSource, raw interface{}) ([]map[string]interface{}, error) {
	if source == ImportSourceSub2API {
		obj, ok := raw.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("sub2api payload must be an object with accounts")
		}
		return mapEntries(obj["accounts"])
	}
	if source == ImportSourceCodex || source == ImportSourceAxonHub {
		if obj, ok := raw.(map[string]interface{}); ok {
			if _, has := obj["tokens"]; !has && (source == ImportSourceCodex || source == ImportSourceAxonHub) {
				return nil, fmt.Errorf("%s payload requires nested tokens", source)
			}
		}
	}
	return mapEntries(raw)
}

func mapEntries(raw interface{}) ([]map[string]interface{}, error) {
	switch value := raw.(type) {
	case map[string]interface{}:
		return []map[string]interface{}{value}, nil
	case []interface{}:
		entries := make([]map[string]interface{}, 0, len(value))
		for _, item := range value {
			obj, ok := item.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("account entry must be an object")
			}
			entries = append(entries, obj)
		}
		return entries, nil
	default:
		return nil, fmt.Errorf("payload must be an object or array")
	}
}

func explicitEntryToken(source ImportSource, obj map[string]interface{}) (importToken, error) {
	// The existing typed parser remains the canonical mapping for CPA/Sub2API.
	if source == ImportSourceCPA || source == ImportSourceSub2API {
		data, _ := json.Marshal(obj)
		if source == ImportSourceSub2API {
			var account sub2apiAccountEntry
			if err := json.Unmarshal(data, &account); err != nil {
				return importToken{}, err
			}
			tokens := sub2apiAccountEntryToTokens(account)
			if len(tokens) != 1 { return importToken{}, fmt.Errorf("unsupported or empty credentials") }
			return tokens[0], nil
		}
		tokens := jsonAccountEntriesToTokens([]jsonAccountEntry{mustJSONAccountEntry(data)})
		if len(tokens) != 1 { return importToken{}, fmt.Errorf("unsupported or empty credentials") }
		return tokens[0], nil
	}
	return tokenFromLooseEntry(source, obj)
}

func mustJSONAccountEntry(data []byte) jsonAccountEntry {
	var entry jsonAccountEntry
	_ = json.Unmarshal(data, &entry)
	return entry
}

func tokenFromLooseEntry(source ImportSource, obj map[string]interface{}) (importToken, error) {
	tokens := objectValue(obj, "tokens")
	meta := objectValue(obj, "meta")
	provider := objectValue(obj, "providerSpecificData")
	get := func(keys ...string) string {
		for _, key := range keys {
			for _, candidate := range []map[string]interface{}{obj, tokens, meta, provider} {
				if candidate != nil { if value := scalarString(candidate[key]); value != "" { return value } }
			}
		}
		return ""
	}
	t := importToken{
		name: get("name", "label", "account_note"),
		email: get("email"),
		refreshToken: get("refresh_token", "refreshToken"),
		sessionToken: get("session_token", "sessionToken"),
		accessToken: get("access_token", "accessToken"),
		idToken: get("id_token", "idToken"),
		accountID: get("account_id", "id"),
		chatgptAccountID: get("chatgpt_account_id", "chatgptAccountId", "workspace_id"),
		planType: get("plan_type", "chatgpt_plan_type", "chatgptPlanType"),
		expiresAt: get("expires_at", "expiresAt", "expired", "expires"),
	}
	if t.name == "" { t.name = t.email }
	if source == ImportSource9Router && t.accessToken == "" && t.refreshToken == "" { return importToken{}, fmt.Errorf("missing accessToken/refreshToken") }
	return t, nil
}

func objectValue(obj map[string]interface{}, key string) map[string]interface{} {
	value, _ := obj[key].(map[string]interface{})
	return value
}

func canonicalImportRecordFromToken(source ImportSource, token importToken) CanonicalImportRecord {
	seed := normalizeTokenCredentialSeed(tokenCredentialSeed{
		refreshToken: token.refreshToken, sessionToken: token.sessionToken, accessToken: token.accessToken,
		idToken: token.idToken, accountID: token.accountID, email: token.email, planType: token.planType,
		expiresAtRaw: token.expiresAt,
	})
	workspace := effectiveWorkspaceIDFromSeed(seed)
	email := strings.ToLower(strings.TrimSpace(seed.email))
	identity := ""
	if email != "" && workspace != "" { identity = "oauth:" + email + ":" + workspace
	} else if workspace != "" { identity = "workspace:" + workspace
	} else if seed.accountID != "" { identity = "source:" + string(source) + ":" + strings.ToLower(seed.accountID) }
	aliasInput := seed.refreshToken + "\x00" + seed.sessionToken + "\x00" + seed.accessToken
	hash := sha256.Sum256([]byte(aliasInput))
	return CanonicalImportRecord{Source: source, Name: token.name, Email: email, AccountID: seed.accountID, UserID: seed.userID, WorkspaceID: workspace, IdentityKey: identity, CredentialAlias: hex.EncodeToString(hash[:]), RefreshToken: seed.refreshToken, SessionToken: seed.sessionToken, AccessToken: seed.accessToken, IDToken: seed.idToken, ExpiresAt: token.expiresAt, PlanType: seed.planType}
}
