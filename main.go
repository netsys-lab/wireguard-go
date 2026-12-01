//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

const (
	ENV_WG_TUN_FD             = "WG_TUN_FD"
	ENV_WG_UAPI_FD            = "WG_UAPI_FD"
	ENV_WG_PROCESS_FOREGROUND = "WG_PROCESS_FOREGROUND"
	ENV_WG_PPROF_ADDR         = "WG_PPROF_ADDR"
)

// startPprof serves the net/http/pprof endpoints on the address in WG_PPROF_ADDR in a
// background goroutine. It is only started when the variable is set and non-empty;
// otherwise no port is opened. A failing listener is logged as an error and does not
// stop the process.
func startPprof(logger *device.Logger) {
	addr := os.Getenv(ENV_WG_PPROF_ADDR)
	if addr == "" {
		return
	}
	go func() {
		logger.Verbosef("pprof listening on %s", addr)
		if err := http.ListenAndServe(addr, nil); err != nil {
			logger.Errorf("pprof server: %v", err)
		}
	}()
}

func printUsage() {
	fmt.Printf("Usage: %s [-f/--foreground] INTERFACE-NAME\n", os.Args[0])
}

func warning() {
	switch runtime.GOOS {
	case "linux", "freebsd", "openbsd":
		if os.Getenv(ENV_WG_PROCESS_FOREGROUND) == "1" {
			return
		}
	default:
		return
	}

	fmt.Fprintln(os.Stderr, "┌──────────────────────────────────────────────────────┐")
	fmt.Fprintln(os.Stderr, "│                                                      │")
	fmt.Fprintln(os.Stderr, "│   This is the SCION-IP translation (Scitra) fork     │")
	fmt.Fprintln(os.Stderr, "│   of wireguard-go. The WireGuard kernel module       │")
	fmt.Fprintln(os.Stderr, "│   cannot translate between IPv6 and SCION, so this   │")
	fmt.Fprintln(os.Stderr, "│   userspace daemon is required for SCION traffic.    │")
	fmt.Fprintln(os.Stderr, "│                                                      │")
	fmt.Fprintln(os.Stderr, "└──────────────────────────────────────────────────────┘")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("wireguard-go v%s\n\nUserspace WireGuard daemon for %s-%s.\nInformation available at https://www.wireguard.com.\nCopyright (C) Jason A. Donenfeld <Jason@zx2c4.com>.\n", Version, runtime.GOOS, runtime.GOARCH)
		return
	}

	warning()

	var foreground bool
	var interfaceName string
	if len(os.Args) < 2 || len(os.Args) > 3 {
		printUsage()
		return
	}

	switch os.Args[1] {

	case "-f", "--foreground":
		foreground = true
		if len(os.Args) != 3 {
			printUsage()
			return
		}
		interfaceName = os.Args[2]

	default:
		foreground = false
		if len(os.Args) != 2 {
			printUsage()
			return
		}
		interfaceName = os.Args[1]
	}

	if !foreground {
		foreground = os.Getenv(ENV_WG_PROCESS_FOREGROUND) == "1"
	}

	// get log level (default: info)

	logLevel := func() int {
		switch os.Getenv("LOG_LEVEL") {
		case "verbose", "debug":
			return device.LogLevelVerbose
		case "error":
			return device.LogLevelError
		case "silent":
			return device.LogLevelSilent
		}
		return device.LogLevelVerbose //changed for debugging
	}()

	// open TUN device (or use supplied fd)

	tdev, err := func() (tun.Device, error) {
		tunFdStr := os.Getenv(ENV_WG_TUN_FD)
		if tunFdStr == "" {
			return tun.CreateTUN(interfaceName, device.DefaultMTU)
		}

		// construct tun device from supplied fd

		fd, err := strconv.ParseUint(tunFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		err = unix.SetNonblock(int(fd), true)
		if err != nil {
			return nil, err
		}

		file := os.NewFile(uintptr(fd), "")
		return tun.CreateTUNFromFile(file, device.DefaultMTU)
	}()

	if err == nil {
		realInterfaceName, err2 := tdev.Name()
		if err2 == nil {
			interfaceName = realInterfaceName
		}
	}

	logger := device.NewLogger(
		logLevel,
		fmt.Sprintf("(%s) ", interfaceName),
	)

	logger.Verbosef("Starting wireguard-go version %s", Version)

	if err != nil {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}

	// open UAPI file (or use supplied fd)

	fileUAPI, err := func() (*os.File, error) {
		uapiFdStr := os.Getenv(ENV_WG_UAPI_FD)
		if uapiFdStr == "" {
			return ipc.UAPIOpen(interfaceName)
		}

		// use supplied fd

		fd, err := strconv.ParseUint(uapiFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		return os.NewFile(uintptr(fd), ""), nil
	}()
	if err != nil {
		logger.Errorf("UAPI listen error: %v", err)
		os.Exit(ExitSetupFailed)
		return
	}
	// daemonize the process

	if !foreground {
		env := os.Environ()
		env = append(env, fmt.Sprintf("%s=3", ENV_WG_TUN_FD))
		env = append(env, fmt.Sprintf("%s=4", ENV_WG_UAPI_FD))
		env = append(env, fmt.Sprintf("%s=1", ENV_WG_PROCESS_FOREGROUND))
		files := [3]*os.File{}
		if os.Getenv("LOG_LEVEL") != "" && logLevel != device.LogLevelSilent {
			files[0], _ = os.Open(os.DevNull)
			files[1] = os.Stdout
			files[2] = os.Stderr
		} else {
			files[0], _ = os.Open(os.DevNull)
			files[1], _ = os.Open(os.DevNull)
			files[2], _ = os.Open(os.DevNull)
		}
		attr := &os.ProcAttr{
			Files: []*os.File{
				files[0], // stdin
				files[1], // stdout
				files[2], // stderr
				tdev.File(),
				fileUAPI,
			},
			Dir: ".",
			Env: env,
		}

		path, err := os.Executable()
		if err != nil {
			logger.Errorf("Failed to determine executable: %v", err)
			os.Exit(ExitSetupFailed)
		}

		process, err := os.StartProcess(
			path,
			os.Args,
			attr,
		)
		if err != nil {
			logger.Errorf("Failed to daemonize: %v", err)
			os.Exit(ExitSetupFailed)
		}
		process.Release()
		return
	}

	//First SCION CONFIG
	scionConfig := device.ScionDeviceConfigFromEnv()
	bootstrapURL := os.Getenv("SCION_BOOTSTRAP_URL")
	scionConfig.InterfaceName = interfaceName

	if os.Getenv("SCION_ENABLED") == "true" {
		scionConfig.Enabled = true
		logger.Verbosef("SCION_ENABLED == true")
	} else {
		scionConfig.Enabled = false
		logger.Verbosef("SCION_ENABLED == false")
	}
	logger.Verbosef("scionConfig.policyFile: %v", scionConfig.PolicyFile)
	logger.Verbosef("policyFile: %v", os.Getenv("SCION_POLICY_FILE"))

	if bootstrapURL != "" {
		if scionConfig.ConfigDir == "" {
			scionConfig.ConfigDir = filepath.Join(os.TempDir(), "wg-scion")
		}
	} else {
		logger.Verbosef("No SCION_BOOTSTRAP_URL! Set SCION to false")
		scionConfig.Enabled = false
	}
	scionRetryOptions := device.InfiniteSCIONInitRetryOptions()
	device := device.NewDevice(tdev, conn.NewDefaultBind(), logger, scionConfig)
	if device == nil {
		logger.Errorf("Failed to create device")
		os.Exit(ExitSetupFailed)
	}

	logger.Verbosef("Device started")

	startPprof(logger)

	errs := make(chan error)
	term := make(chan os.Signal, 1)

	uapi, err := ipc.UAPIListen(interfaceName, fileUAPI)
	if err != nil {
		logger.Errorf("Failed to listen on uapi socket: %v", err)
		os.Exit(ExitSetupFailed)
	}

	go func() {
		for {
			conn, err := uapi.Accept()
			if err != nil {
				errs <- err
				return
			}
			go device.IpcHandle(conn)
		}
	}()

	logger.Verbosef("UAPI listener started")

	//Tunnel Setup we fetch Bootstrap
	// Tunnel Setup: fetch SCION bootstrap data through the tunnel and initialize SCION.

	if bootstrapURL != "" && scionConfig.Enabled {
		go func() {
			//scionConfig.Enabled = true

			if scionConfig.ConfigDir == "" {
				scionConfig.ConfigDir = filepath.Join(os.TempDir(), "wg-scion")
			}

			err := device.InitSCIONWithBootstrapRetry(
				context.Background(),
				scionConfig,
				bootstrapURL,
				scionRetryOptions,
			)
			if err != nil {
				logger.Errorf("SCION bootstrap/init worker stopped: %v", err)
				return
			}

			logger.Verbosef("SCION bootstrap/init worker finished successfully")
		}()
	} else {
		logger.Verbosef("No SCION_BOOTSTRAP_URL, skipping SCION bootstrap")
	}
	// wait for program to terminate

	signal.Notify(term, unix.SIGTERM)
	signal.Notify(term, os.Interrupt)

	select {
	case <-term:
	case <-errs:
	case <-device.Wait():
	}

	// clean up

	uapi.Close()
	device.Close()

	logger.Verbosef("Shutting down")
}
