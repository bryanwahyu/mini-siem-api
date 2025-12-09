package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"

	"server-analyst/mini-siem-api/api"
	docs "server-analyst/mini-siem-api/api/docs"
	"server-analyst/mini-siem-api/config"
	"server-analyst/mini-siem-api/infra/actions"
	"server-analyst/mini-siem-api/infra/correlation"
	"server-analyst/mini-siem-api/infra/database"
	"server-analyst/mini-siem-api/infra/enrichment"
	"server-analyst/mini-siem-api/infra/metrics"
	"server-analyst/mini-siem-api/infra/repositories"
	"server-analyst/mini-siem-api/infra/services"
	"server-analyst/mini-siem-api/infra/threat_intel"
)

func main() {
	logger := zerolog.New(os.Stdout).With().Timestamp().Logger()

	cfg, err := config.Load()
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to load config")
	}

	docs.SwaggerInfo.Title = "Mini SIEM API"
	docs.SwaggerInfo.Description = "Rule-based anomaly detection API with event ingestion, detections, and analyst decisions"
	docs.SwaggerInfo.Version = "1.0"
	docs.SwaggerInfo.BasePath = "/"

	db, err := database.Open(cfg.Database)
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to connect database")
	}
	defer func() {
		sqlDB, err := db.DB()
		if err == nil {
			_ = sqlDB.Close()
		}
	}()

	if err := repositories.AutoMigrate(db); err != nil {
		logger.Fatal().Err(err).Msg("failed to migrate database")
	}

	promRegistry := prometheus.DefaultRegisterer
	metricCollector := metrics.New(promRegistry)
	archiver := cfg.MinIOArchiver()

	eventRepo := repositories.NewEventRepository(db)
	detectionRepo := repositories.NewDetectionRepository(db)
	ruleRepo := repositories.NewRuleRepository(db)
	decisionRepo := repositories.NewDecisionRepository(db)

	ctx := context.Background()

	// Initialize threat intelligence providers
	var threatIntelProvider threat_intel.ThreatIntelProvider
	if cfg.ThreatIntel.Enabled {
		providers := []threat_intel.ThreatIntelProvider{}

		if cfg.ThreatIntel.AlienVaultOTXKey != "" {
			otx := threat_intel.NewAlienVaultOTXProvider(cfg.ThreatIntel.AlienVaultOTXKey)
			if otx != nil {
				providers = append(providers, otx)
				logger.Info().Msg("AlienVault OTX threat intelligence enabled")
			}
		}

		if cfg.ThreatIntel.AbuseIPDBKey != "" {
			abuseipdb := threat_intel.NewAbuseIPDBProvider(cfg.ThreatIntel.AbuseIPDBKey)
			if abuseipdb != nil {
				providers = append(providers, abuseipdb)
				logger.Info().Msg("AbuseIPDB threat intelligence enabled")
			}
		}

		if len(providers) > 0 {
			threatIntelProvider = threat_intel.NewMultiProvider(providers...)
		}
	}

	// Initialize enrichment service
	enrichmentSvc := enrichment.NewEnrichmentService(threatIntelProvider, logger, cfg.ThreatIntel.Enabled)

	// Initialize correlation engine
	correlationEngine := correlation.NewCorrelationEngine(logger, cfg.Correlation.Enabled)
	if cfg.Correlation.Enabled {
		logger.Info().Msg("Correlation engine enabled")
	}

	// Initialize auto-blocking service
	var blockerSvc *actions.IPBlockerService
	if cfg.AutoBlock.Enabled {
		var executor actions.ActionExecutor

		if cfg.AutoBlock.Method == "ufw" {
			executor = actions.NewUFWExecutor(logger)
			logger.Info().Str("method", "ufw").Bool("dry_run", cfg.AutoBlock.DryRun).Msg("Auto-blocking enabled")
		} else {
			executor = actions.NewIptablesExecutor(logger)
			logger.Info().Str("method", "iptables").Bool("dry_run", cfg.AutoBlock.DryRun).Msg("Auto-blocking enabled")
		}

		blockerSvc = actions.NewIPBlockerService(executor, logger, cfg.AutoBlock.Enabled, cfg.AutoBlock.DryRun)
	}

	eventService, err := services.NewEventService(
		ctx,
		eventRepo,
		detectionRepo,
		ruleRepo,
		archiver,
		metricCollector,
		logger,
		enrichmentSvc,
		correlationEngine,
		blockerSvc,
	)
	if err != nil {
		logger.Fatal().Err(err).Msg("failed to initialise event service")
	}

	ruleService := services.NewRuleService(ruleRepo, eventService, logger)
	decisionService := services.NewDecisionService(decisionRepo, detectionRepo, logger)

	deps := api.Dependencies{
		EventService:    eventService,
		RuleService:     ruleService,
		DecisionService: decisionService,
		EventRepo:       eventRepo,
		DetectionRepo:   detectionRepo,
		Logger:          logger,
		RateLimiter:     cfg.BuildLimiter(),
		AdminAPIKey:     cfg.Server.AdminAPIKey,
		Metrics:         metricCollector,
		DB:              db,
		Archiver:        archiver,
	}

	router := api.NewRouter(deps)

	srv := &http.Server{
		Addr:         cfg.Server.Address,
		Handler:      router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		logger.Info().Str("addr", cfg.Server.Address).Msg("mini SIEM API started")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal().Err(err).Msg("http server crashed")
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctxShutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	logger.Info().Msg("shutting down mini SIEM API")
	if err := srv.Shutdown(ctxShutdown); err != nil {
		logger.Error().Err(err).Msg("graceful shutdown failed")
	}
}
