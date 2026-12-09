package authz

// PrincipalACLConfig describes the configuration for principal-based access control.
type PrincipalACLConfig struct {
	AllowList []string `desc:"principals that are allowed" mapstructure:"allow-list"`
	DenyList  []string `desc:"principals that are denied"  mapstructure:"deny-list"`
	// AllowByDefault controls the outcome when AllowList is empty (no allow
	// rule configured). Mirrors NetworkACLConfig.AllowByDefault; defaults to
	// false (deny) so an unconfigured ACL fails closed.
	AllowByDefault bool `desc:"allow when no allow list is configured; denied when false" mapstructure:"allow-by-default"`
}
