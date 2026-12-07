package net_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dioad/net/authz"
	"github.com/dioad/net/authz/prefixlist"
	"github.com/dioad/net/destination"
	"github.com/dioad/net/dns"
	"github.com/dioad/net/http"
	"github.com/dioad/net/smtp"
	"github.com/dioad/net/smtp/mtasts"
	"github.com/dioad/net/smtp/mx"
	"github.com/dioad/net/tls"
)

// Test_ConfigStructs_PropertiesHaveDesc keeps every config property described
// in --help, config examples and schemas: a property needs a desc tag unless
// it is not decoded from configuration or is hidden from flags.
func Test_ConfigStructs_PropertiesHaveDesc(t *testing.T) {
	roots := []reflect.Type{
		reflect.TypeFor[authz.NetworkACLConfig](),
		reflect.TypeFor[authz.PrincipalACLConfig](),
		reflect.TypeFor[prefixlist.Config](),
		reflect.TypeFor[destination.Config](),
		reflect.TypeFor[dns.TLSARecord](),
		reflect.TypeFor[dns.TemplatedFileTXTRecord](),
		reflect.TypeFor[dns.TXTRecord](),
		reflect.TypeFor[http.CookieConfig](),
		reflect.TypeFor[http.CORSConfig](),
		reflect.TypeFor[http.ClientIPConfig](),
		reflect.TypeFor[http.OperationsConfig](),
		reflect.TypeFor[smtp.DomainRecords](),
		reflect.TypeFor[mtasts.Config](),
		reflect.TypeFor[mx.Record](),
		reflect.TypeFor[tls.ServerConfig](),
		reflect.TypeFor[tls.ClientConfig](),
	}

	seen := map[reflect.Type]bool{}
	for _, root := range roots {
		checkDesc(t, root, seen)
	}
}

func checkDesc(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()

	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct || seen[typ] {
		return
	}
	seen[typ] = true

	for field := range typ.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("mapstructure"), ",")
		if name == "-" || !field.IsExported() {
			continue
		}

		if _, hidden := strings.CutPrefix(field.Tag.Get("flag"), ",hidden"); hidden {
			continue
		}

		checkDesc(t, field.Type, seen)

		// A struct-valued property is a group of flags, not a flag itself.
		if elem := derefType(field.Type); elem.Kind() == reflect.Struct && field.Type.Kind() != reflect.Slice {
			continue
		}

		if field.Tag.Get("desc") == "" {
			t.Errorf("%s.%s has no desc tag", typ, field.Name)
		}
	}
}

func derefType(typ reflect.Type) reflect.Type {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}

	return typ
}
