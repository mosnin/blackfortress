module example.com/demo

go 1.21

toolchain go1.21.5

require (
	github.com/gin-gonic/gin v1.7.0
	golang.org/x/text v0.3.5 // indirect
	"github.com/example/quoted" v1.2.3
	example.com/local v0.0.0
)

require github.com/sirupsen/logrus v1.8.1

require golang.org/x/net v0.0.0-20210226172049-e18ecbb05110 // indirect

replace example.com/local => ../local

replace github.com/example/quoted v1.2.3 => github.com/example/quoted-fork v1.2.4
