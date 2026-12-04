module github.com/chaitin/BFE-safeline-module

go 1.16

require (
	github.com/baidu/go-lib v0.0.0-20200819072111-21df249f5e6a
	github.com/bfenetworks/bfe v1.4.0
	github.com/chaitin/t1k-go v1.6.0
	gopkg.in/gcfg.v1 v1.2.3
)

// The version required by t1k-go v1.6.0 has build constraints unsupported by Go 1.16.
replace golang.org/x/xerrors => golang.org/x/xerrors v0.0.0-20200804184101-5ec99f83aff1
