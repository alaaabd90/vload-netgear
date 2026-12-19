//go:build !linux

package main

import (
	"errors"
	"time"
)

func setSystemClock(time.Time) error { return errors.New("clock repair requires Linux") }
