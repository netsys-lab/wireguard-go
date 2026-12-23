package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.zx2c4.com/wireguard/scionlog"
	bootstrap "golang.zx2c4.com/wireguard/translator/bootstrap"
)

type SCIONInitRetryOptions struct {
	// MaxAttempts <= 0 means retry forever.
	MaxAttempts      int
	RetryDelay       time.Duration
	BootstrapTimeout time.Duration
}

func DefaultSCIONInitRetryOptions() SCIONInitRetryOptions {
	return SCIONInitRetryOptions{
		MaxAttempts:      3,
		RetryDelay:       3 * time.Second,
		BootstrapTimeout: 10 * time.Second,
	}
}

func InfiniteSCIONInitRetryOptions() SCIONInitRetryOptions {
	return SCIONInitRetryOptions{
		MaxAttempts:      0,
		RetryDelay:       3 * time.Second,
		BootstrapTimeout: 10 * time.Second,
	}
}

// InitSCIONWithBootstrapRetry downloads the bootstrap files from bootstrapURL
// (if it is not empty) into scionConfig.ConfigDir and starts SCION with them,
// with up to options.MaxAttempts attempts (0 or less: no limit) and
// options.RetryDelay between them. Each download is bounded by
// options.BootstrapTimeout. A bootstrap error that another attempt cannot fix
// (bootstrap.Error.Retryable is false) ends the attempts at once. Failures are
// returned as *bootstrap.Error: the download error, or CodeSCIONInitFailed if
// SCION did not start; after the last attempt the last of them is returned.
// Cancellation of ctx and closing the device end it with a plain error.
func (device *Device) InitSCIONWithBootstrapRetry(
	ctx context.Context,
	scionConfig ScionDeviceConfig,
	bootstrapURL string,
	options SCIONInitRetryOptions,
) error {
	return device.initSCIONWithBootstrapRetry(ctx, scionConfig, bootstrapURL, options,
		bootstrap.FetchWithOptions, device.initSCIONAttempt)
}

// fetchFunc downloads the bootstrap files of baseURL into configDir.
type fetchFunc func(ctx context.Context, baseURL, configDir string, opts bootstrap.Options) error

// initSCIONWithBootstrapRetry implements InitSCIONWithBootstrapRetry with the
// download done by fetch and the start done by initSCION, so that tests can
// replace both.
func (device *Device) initSCIONWithBootstrapRetry(
	ctx context.Context,
	scionConfig ScionDeviceConfig,
	bootstrapURL string,
	options SCIONInitRetryOptions,
	fetch fetchFunc,
	initSCION func(ScionDeviceConfig) error,
) error {
	err := device.runStartAttempts(ctx, scionConfig, bootstrapURL, options, fetch, initSCION)
	if err != nil {
		device.startFailed(err)
	}
	return err
}

// runStartAttempts runs the attempts of initSCIONWithBootstrapRetry and
// returns its result.
func (device *Device) runStartAttempts(
	ctx context.Context,
	scionConfig ScionDeviceConfig,
	bootstrapURL string,
	options SCIONInitRetryOptions,
	fetch fetchFunc,
	initSCION func(ScionDeviceConfig) error,
) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if options.RetryDelay <= 0 {
		options.RetryDelay = 3 * time.Second
	}

	if options.BootstrapTimeout <= 0 {
		options.BootstrapTimeout = 10 * time.Second
	}

	if !scionConfig.Enabled {
		device.scionLog.Infof(scionlog.ComponentInit, "SCION retry init skipped: SCION disabled")
		return nil
	}

	if scionConfig.ConfigDir == "" {
		scionConfig.ConfigDir = filepath.Join(os.TempDir(), "wg-scion")
	}

	// The cleaned address for errors of the SCION start; empty if the address
	// is unusable, which the download reports itself.
	address, _ := bootstrap.NormalizeAddress(bootstrapURL)
	initFailed := func(attempt int, err error) error {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init attempt %d failed: %v",
			attempt, err)
		return &bootstrap.Error{
			Code:    bootstrap.CodeSCIONInitFailed,
			Address: address,
			Detail:  err.Error(),
			Err:     err,
		}
	}

	var lastErr error
	for attempt := 1; ; attempt++ {
		if options.MaxAttempts > 0 && attempt > options.MaxAttempts {
			break
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("SCION init cancelled: %w", ctx.Err())
		case <-device.Wait():
			return fmt.Errorf("SCION init stopped: device closed")
		default:
		}

		device.scionLog.Infof(scionlog.ComponentInit, "SCION bootstrap/init attempt %d started", attempt)
		device.startAttempt(attempt)

		if bootstrapURL != "" {
			bootstrapCtx, cancel := context.WithTimeout(ctx, options.BootstrapTimeout)
			err := fetch(bootstrapCtx, bootstrapURL, scionConfig.ConfigDir, scionConfig.Bootstrap)
			cancel()

			if err != nil {
				code := bootstrapCode(err)
				device.scionLog.Debugf(scionlog.ComponentInit, "SCION bootstrap attempt %d: %v",
					attempt, err)
				if isFinalBootstrapError(err) {
					// Another attempt cannot help: the address, the server or the
					// user's permission has to change.
					device.scionLog.Errorf(scionlog.ComponentInit,
						"SCION bootstrap failed: code=%s, not retried", code)
					return err
				}
				lastErr = err
				device.startAttemptFailed(err)
				device.scionLog.Infof(scionlog.ComponentInit,
					"SCION bootstrap attempt %d failed: code=%s", attempt, code)
			} else {
				device.scionLog.Infof(scionlog.ComponentInit, "SCION bootstrap attempt %d succeeded", attempt)

				if err := initSCION(scionConfig); err != nil {
					lastErr = initFailed(attempt, err)
					device.startAttemptFailed(lastErr)
				} else {
					device.scionLog.Infof(scionlog.ComponentInit, "SCION initialized after %d attempt(s)", attempt)
					device.startReady()
					return nil
				}
			}
		} else {
			device.scionLog.Infof(scionlog.ComponentInit,
				"No SCION bootstrap URL provided, trying InitSCION from config dir: %s",
				scionConfig.ConfigDir)

			if err := initSCION(scionConfig); err != nil {
				lastErr = initFailed(attempt, err)
				device.startAttemptFailed(lastErr)
			} else {
				device.scionLog.Infof(scionlog.ComponentInit, "SCION initialized after %d attempt(s)", attempt)
				device.startReady()
				return nil
			}
		}

		if options.MaxAttempts > 0 && attempt >= options.MaxAttempts {
			break
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("SCION init cancelled during retry delay: %w", ctx.Err())
		case <-device.Wait():
			return fmt.Errorf("SCION init stopped during retry delay: device closed")
		case <-time.After(options.RetryDelay):
		}
	}

	if lastErr == nil {
		return fmt.Errorf("SCION init failed after %d attempts", options.MaxAttempts)
	}

	device.scionLog.Errorf(scionlog.ComponentInit,
		"SCION bootstrap/init failed after %d attempts: code=%s",
		options.MaxAttempts, bootstrapCode(lastErr))
	return lastErr
}

// isFinalBootstrapError reports whether err is a bootstrap error that another
// attempt cannot fix (see bootstrap.Error.Retryable).
func isFinalBootstrapError(err error) bool {
	var be *bootstrap.Error
	return errors.As(err, &be) && !be.Retryable()
}

// bootstrapCode returns the code of the *bootstrap.Error in err, or "unknown".
func bootstrapCode(err error) bootstrap.Code {
	var be *bootstrap.Error
	if errors.As(err, &be) {
		return be.Code
	}
	return "unknown"
}
