package conf_test

import (
	"github.com/navidrome/navidrome/conf"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/viper"
)

var _ = Describe("OIDC environment configuration", func() {
	BeforeEach(func() {
		viper.Reset()
		conf.SetViperDefaults()
		viper.SetDefault("datafolder", GinkgoT().TempDir())
		viper.SetDefault("loglevel", "error")
		conf.ResetConf()
		DeferCleanup(conf.PanicOnLogFatal())

		t := GinkgoT()
		t.Setenv("ND_CONFIGFILE", "")
		t.Setenv("ND_OIDC_ENABLED", "true")
		t.Setenv("ND_OIDC_AUTOREDIRECT", "true")
		t.Setenv("ND_OIDC_ISSUERURL", "https://id.example.com")
		t.Setenv("ND_OIDC_CLIENTID", "navidrome-client")
		t.Setenv("ND_OIDC_CLIENTSECRET", "test-client-secret")
		t.Setenv("ND_OIDC_REDIRECTURL", "https://music.example.com/auth/oidc/callback")
		conf.InitConfig("", true)
	})

	It("loads a complete setup without a configuration file or per-user mappings", func() {
		conf.Load(true)
		Expect(conf.Server().ConfigFile).To(BeEmpty())
		Expect(conf.Server().OIDC.Enabled).To(BeTrue())
		Expect(conf.Server().OIDC.AutoRedirect).To(BeTrue())
		Expect(conf.Server().OIDC.ClientID).To(Equal("navidrome-client"))
		Expect(conf.Server().OIDC.ClientSecret).To(Equal("test-client-secret"))
		Expect(conf.Server().OIDC.GroupsClaim).To(Equal("groups"))
		Expect(conf.Server().OIDC.AdminGroups).To(BeEmpty())
		Expect(conf.Server().OIDC.AllowedGroups).To(BeEmpty())
		Expect(conf.Server().OIDC.AllowedDomains).To(BeEmpty())
		Expect(conf.Server().OIDC.AutoCreateUsers).To(BeTrue())
	})

	It("loads the group, domain and account creation settings from the environment", func() {
		t := GinkgoT()
		t.Setenv("ND_OIDC_GROUPSCLAIM", "roles")
		t.Setenv("ND_OIDC_ADMINGROUPS", "admins,operators")
		t.Setenv("ND_OIDC_ALLOWEDGROUPS", "listeners,admins")
		t.Setenv("ND_OIDC_ALLOWEDDOMAINS", "example.com,example.org")
		t.Setenv("ND_OIDC_AUTOCREATEUSERS", "false")

		conf.Load(true)

		Expect(conf.Server().OIDC.GroupsClaim).To(Equal("roles"))
		Expect(conf.Server().OIDC.AdminGroups).To(Equal([]string{"admins", "operators"}))
		Expect(conf.Server().OIDC.AllowedGroups).To(Equal([]string{"listeners", "admins"}))
		Expect(conf.Server().OIDC.AllowedDomains).To(Equal([]string{"example.com", "example.org"}))
		Expect(conf.Server().OIDC.AutoCreateUsers).To(BeFalse())
	})

	DescribeTable("rejects invalid OIDC policies",
		func(variable, value, option string) {
			GinkgoT().Setenv(variable, value)
			Expect(func() { conf.Load(true) }).To(PanicWith(ContainSubstring(option)))
		},
		Entry("blank claim name", "ND_OIDC_GROUPSCLAIM", " ", "OIDC.GroupsClaim"),
		Entry("blank admin group", "ND_OIDC_ADMINGROUPS", "admins, ", "OIDC.AdminGroups"),
		Entry("blank allowed group", "ND_OIDC_ALLOWEDGROUPS", "listeners,", "OIDC.AllowedGroups"),
		Entry("wildcard domain", "ND_OIDC_ALLOWEDDOMAINS", "*.example.com", "OIDC.AllowedDomains"),
		Entry("address instead of domain", "ND_OIDC_ALLOWEDDOMAINS", "alice@example.com", "OIDC.AllowedDomains"),
		Entry("blank allowed domain", "ND_OIDC_ALLOWEDDOMAINS", "example.com,", "OIDC.AllowedDomains"),
	)
})
