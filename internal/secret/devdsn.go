package secret

import (
	"net"
	"path/filepath"
	"regexp"
	"strings"
)

var dsnPattern = regexp.MustCompile(`(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?)://([^:\s/@]+):([^@\s]+)@([^/:\s?'"]+)(?::\d+)?(?:/([^?\s'"]*))?`)

var devPasswords = map[string]bool{
	"postgres": true, "password": true, "pass": true, "test": true, "secret": true,
	"root": true, "admin": true, "dev": true, "mysql": true, "mongo": true, "local": true,
}

// isDevDSN reports whether every connection string on line is either a
// variable reference or a throwaway password on a local host.
func isDevDSN(line, path string) bool {
	serviceIsLocal := isLocalStackFile(path)
	ms := dsnPattern.FindAllStringSubmatch(line, -1)
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		user, pass, host, db := m[1], m[2], strings.ToLower(m[3]), m[4]
		if isVarRef(pass) {
			continue
		}
		if !isLocalHost(host, serviceIsLocal) {
			return false
		}
		p := strings.ToLower(pass)
		if !(devPasswords[p] || strings.EqualFold(pass, user) || (db != "" && strings.EqualFold(pass, db))) {
			return false
		}
	}
	return true
}

func isVarRef(s string) bool {
	return strings.HasPrefix(s, "$") || strings.HasPrefix(s, "{{") || strings.HasPrefix(s, "%(") || strings.HasPrefix(s, "<")
}

// isLocalStackFile reports whether path describes a local or CI stack, where
// a single-label host is a throwaway service container. In a Kubernetes or
// other deployment manifest the same name is a production service.
func isLocalStackFile(path string) bool {
	slash := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(slash)
	switch {
	case strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose."),
		strings.Contains(slash, ".github/workflows/"), strings.Contains(slash, ".forgejo/workflows/"),
		strings.Contains(slash, ".gitea/workflows/"), strings.Contains(slash, ".circleci/"),
		base == ".gitlab-ci.yml",
		strings.HasSuffix(base, ".md"), strings.Contains(base, ".example"), strings.Contains(base, ".sample"):
		return true
	}
	return false
}

func isLocalHost(h string, serviceIsLocal bool) bool {
	h = strings.Trim(h, "[]")
	switch h {
	case "localhost", "host.docker.internal", "0.0.0.0":
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return serviceIsLocal && !strings.Contains(h, ".")
}
