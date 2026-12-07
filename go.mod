module github.com/usbarmory/tamago

go 1.26.2

// Pin the UEFI startup fix compatible with Go 1.26.2.
replace github.com/usbarmory/go-boot => github.com/ninjacato/go-boot v0.0.0-20261207134241-84585594d5fb
