package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	tgbotapi "github.com/egovorukhin/telebot-api"
	"github.com/gocolly/colly"
	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
	"github.com/ringsaturn/tzf"
	"github.com/robfig/cron/v3"
)

var (
	db       *sql.DB
	botToken string
	chatID   int64
	threadID int
	f        tzf.F
	verbose  bool
	location *time.Location
)

// Environment variable names for each flag. A variable that is set takes
// priority over the corresponding command-line flag.
const (
	envBotToken  = "TELEGRAM_TOKEN"
	envChatID    = "TELEGRAM_CHAT_ID"
	envThreadID  = "TELEGRAM_THREAD_ID"
	envVerbose   = "VERBOSE"
	envSkipCheck = "SKIP_FLAG_CHECK"
)

func init() {
	// Define flags for token and chat ID. Each flag also has an environment
	// variable counterpart (see envOverrides) that wins when set.
	flag.StringVar(&botToken, "token", "", "Telegram bot token (env: "+envBotToken+")")
	flag.Int64Var(&chatID, "id", 0, "Telegram chat ID (env: "+envChatID+")")
	flag.IntVar(&threadID, "thread", 0, "Telegram thread ID (env: "+envThreadID+")")
	flag.BoolVar(&verbose, "v", false, "Enable verbose logging (env: "+envVerbose+")")
}

// parseConfig parses flags, applies environment overrides, validates required
// settings, and prepares the timezone finder. It lives outside init() so that
// `go test` (which injects its own -test.* flags) keeps working.
func parseConfig() {
	flag.Parse()

	envOverrides()

	// Check if running in test mode via an environment variable
	if os.Getenv(envSkipCheck) == "" {
		if botToken == "" || chatID == 0 || threadID == 0 {
			log.Fatal("Bot token, chat ID, and thread ID must be provided via flags or environment variables.")
		}
	}

	var err error

	f, err = tzf.NewDefaultFinder()
	if err != nil {
		log.Fatal(err)
	}
	location, err = time.LoadLocation("Asia/Jakarta")
	if err != nil {
		log.Fatal("Failed to load Jakarta timezone:", err)
	}
}

// envOverrides lets every flag be set through an environment variable.
// Environment variables take priority over command-line flags: an env var
// that is set to a non-empty value replaces the flag value. Invalid values
// abort startup instead of being silently ignored.
func envOverrides() {
	if v := os.Getenv(envBotToken); v != "" {
		botToken = v
	}
	if v := os.Getenv(envChatID); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			log.Fatalf("Invalid %s: %q is not a valid integer", envChatID, v)
		}
		chatID = n
	}
	if v := os.Getenv(envThreadID); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			log.Fatalf("Invalid %s: %q is not a valid integer", envThreadID, v)
		}
		threadID = n
	}
	if v := os.Getenv(envVerbose); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			log.Fatalf("Invalid %s: %q is not a valid boolean (true/false/1/0)", envVerbose, v)
		}
		verbose = b
	}
}

func initDB() {
	var err error
	db, err = sql.Open("sqlite3", "ppk.db")
	if err != nil {
		log.Fatal(err)
	}

	query := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE,
		status INTEGER DEFAULT 0
	);`
	_, err = db.Exec(query)
	if err != nil {
		log.Fatal(err)
	}
	// add field strava_name if not exists
	query = `ALTER TABLE users ADD COLUMN strava_name TEXT;`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding strava_name field:", err)
	}

	query = `ALTER TABLE users ADD COLUMN deleted_at INTEGER;`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding deleted_at field:", err)
	}
	query = `CREATE INDEX IF NOT EXISTS idx_deleted_at ON users (deleted_at);`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding deleted_at index:", err)
	}

	query = `CREATE INDEX IF NOT EXISTS idx_username_deleted_at ON users (username, deleted_at);`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding username_deleted_at index:", err)
	}

	query = `ALTER TABLE users ADD COLUMN strava_id_text TEXT;`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding strava_id_text field:", err)
	}
	query = `CREATE UNIQUE INDEX IF NOT EXISTS idx_strava_id_text ON users (strava_id_text);`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding strava_id_text index:", err)
	}

	query = `ALTER TABLE users ADD COLUMN distance NUMERIC NOT NULL DEFAULT 0;`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding distance field:", err)
	}

	query = `ALTER TABLE users ADD COLUMN elevation_gain NUMERIC NOT NULL DEFAULT 0;`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding distance field:", err)
	}

	query = `ALTER TABLE users ADD COLUMN activity_ids TEXT NOT NULL DEFAULT '';`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding activity_ids field:", err)
	}

	query = `ALTER TABLE users ADD COLUMN followed TEXT NOT NULL DEFAULT '';`
	_, err = db.Exec(query)
	if err != nil {
		log.Println("Error adding follows field:", err)
	}
}

var jakartaLocation *time.Location

func resetStatus(ctx context.Context, username string, status int, meta Activity) error {
	username = strings.ToLower(username)

	var exists bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL)", username).Scan(&exists)
	if err != nil {
		return err
	}

	sync.OnceFunc(func() {
		jakartaLocation, err = time.LoadLocation("Asia/Jakarta")
		if err != nil {
			log.Fatal("Failed to load Jakarta timezone:", err)
		}
	})()

	nowYear, nowWeek := time.Now().In(jakartaLocation).ISOWeek()
	tYear, tWeek := time.Unix(int64(status), 0).In(jakartaLocation).ISOWeek()

	sportType := meta.SportType

	isRunning := true
	sportType = strings.ToLower(sportType)
	if nowYear != tYear || nowWeek != tWeek || (sportType != "run" && sportType != "trailrun" && sportType != "walk" && sportType != "hike") {
		meta.DistanceMeter = 0.0
		meta.ElevationGain = 0.0
		isRunning = false
	}

	if exists {

		var activityID sql.NullString
		err = db.QueryRowContext(ctx, "SELECT activity_ids FROM users WHERE username = ? AND deleted_at IS NULL", username).Scan(&activityID)
		if err != nil {
			return err
		}

		activityUpdate := activityID.String + meta.ActivityID + ","

		activityIDs := strings.Split(activityID.String, ",")
		if isRunning && isExistInSliceOfStrings(activityIDs, meta.ActivityID) {
			meta.DistanceMeter = 0.0
			meta.ElevationGain = 0.0
			activityUpdate = activityID.String
		}

		_, err = db.ExecContext(ctx, "UPDATE users SET status = ? , distance = distance + ?, activity_ids = ?, elevation_gain = elevation_gain + ? WHERE username = ? AND deleted_at IS NULL",
			status,
			meta.DistanceMeter,
			activityUpdate,
			meta.ElevationGain,
			username,
		)
	} else {
		_, err = db.ExecContext(ctx, "INSERT INTO users (username, status, distance, activity_ids, elevation_gain) VALUES (?, ?, ?, ?, ?)",
			username,
			status,
			meta.DistanceMeter,
			","+meta.ActivityID,
			meta.ElevationGain,
		)
	}

	return err
}

// Add new function to check and notify users with high status
func notifyHighStatusUsers(ctx context.Context, bot *tgbotapi.BotAPI) {
	rows, err := db.QueryContext(ctx, "SELECT username, status FROM users WHERE deleted_at IS NULL ORDER BY status, username")
	if err != nil {
		log.Println("Error querying users:", err)
		return
	}
	defer rows.Close()

	now := time.Now()

	var pemalas []string
	for rows.Next() {
		var username string
		var status int
		if err := rows.Scan(&username, &status); err != nil {
			log.Println("Error scanning username:", err)
			continue
		}

		if status < 3 {
			continue
		}

		// handle old value
		if status < 20 && status >= 3 {
			pemalas = append(pemalas, fmt.Sprintf("@%s: %d hari", username, status))
			continue
		}

		dif := now.Sub(time.Unix(int64(status), 0))

		// check if status is older than 3 days
		if dif.Hours() < 24*3 {
			continue
		}

		days := int(dif.Hours() / 24)
		remainingHours := int(dif.Hours()) % 24
		remainingMinutes := int(dif.Minutes()) % 60

		duration := fmt.Sprintf("%d hari %d jam %d menit", days, remainingHours, remainingMinutes)

		pemalas = append(pemalas, fmt.Sprintf("@%s: %s", username, duration))
	}

	if err = rows.Err(); err != nil {
		log.Println("Error iterating rows:", err)
		return
	}

	if len(pemalas) > 0 {
		message := "🚨 Reminder untuk olahraga!\n\nUser yang belum olahraga 3 hari atau lebih:\n" +
			strings.Join(pemalas, "\n") +
			"\n\nJangan lupa kirim link aktivitas Strava untuk mereset status ya!"
		msg := tgbotapi.NewMessage(chatID, message)
		msg.MessageThreadId = threadID
		_, err := bot.Send(msg)
		if err != nil {
			log.Println("Error sending notification:", err)
		}
		return
	}

	message := "🎉 Selamat! Semua user rajin berolahraga! Pertahankan ya! 💪"
	msg := tgbotapi.NewMessage(chatID, message)
	msg.MessageThreadId = threadID
	_, err = bot.Send(msg)
	if err != nil {
		log.Println("Error sending notification:", err)
	}
}

// Update startDailyIncrementJob to include both cron jobs
func startDailyIncrementJob(ctx context.Context, bot *tgbotapi.BotAPI) *cron.Cron {
	var err error
	location, err = time.LoadLocation("Asia/Jakarta")
	if err != nil {
		log.Fatal("Failed to load Jakarta timezone:", err)
	}

	c := cron.New(cron.WithLocation(location))

	// 8 AM job to notify about high status users
	_, err = c.AddFunc("0 8 * * *", func() {
		notifyHighStatusUsers(ctx, bot)
	})
	if err != nil {
		log.Fatal("Failed to schedule notification cron job:", err)
	}

	// 00:05 AM every monday job to reset distance
	_, err = c.AddFunc("5 0 * * 1", func() {
		msgText, err := getDistance(ctx, true, false)
		if err != nil {
			msg := tgbotapi.NewMessage(chatID, "Error retrieving distance.")
			msg.MessageThreadId = threadID
			bot.Send(msg)
		}

		msg := tgbotapi.NewMessage(chatID, msgText)
		msg.MessageThreadId = threadID
		bot.Send(msg)

		_, err = db.ExecContext(ctx, "UPDATE users SET distance = 0, activity_ids = '', elevation_gain = 0 WHERE deleted_at IS NULL")
		if err != nil {
			log.Println("Error resetting distance:", err)
		}
	})
	if err != nil {
		log.Fatal("Failed to schedule distance reset cron job:", err)
	}

	c.Start()
	log.Println("Scheduled daily jobs: increment at 12 AM and notifications at 8 AM Jakarta time.")
	return c
}

// Checks if the user is an admin in the chat
func isAdmin(bot *tgbotapi.BotAPI, chatID int64, userID int64) bool {
	admins, err := bot.GetChatAdministrators(tgbotapi.ChatAdministratorsConfig{
		ChatConfig: tgbotapi.ChatConfig{ChatID: chatID},
	})
	if err != nil {
		log.Println("Error fetching admins:", err)
		return false
	}

	for _, admin := range admins {
		if admin.User.ID == userID {
			return true
		}
	}
	return false
}

// Retrieves the top 10 users ordered by status (descending)
func getTopStats(ctx context.Context) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT username, status FROM users WHERE deleted_at IS NULL ORDER BY status, username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now()

	var stats []string
	for rows.Next() {
		var username string
		var status int
		err := rows.Scan(&username, &status)
		if err != nil {
			return nil, err
		}

		if status < 3 {
			continue
		}

		// handle old value
		if status < 20 && status >= 3 {
			stats = append(stats, fmt.Sprintf("@%s: %d hari", username, status))
			continue
		}

		dif := now.Sub(time.Unix(int64(status), 0))

		// check if status is older than 3 days
		if dif.Hours() < 24*3 {
			continue
		}

		days := int(dif.Hours() / 24)
		remainingHours := int(dif.Hours()) % 24
		remainingMinutes := int(dif.Minutes()) % 60

		duration := fmt.Sprintf("%d hari %d jam %d menit", days, remainingHours, remainingMinutes)

		stats = append(stats, fmt.Sprintf("@%s: %s", username, duration))
	}

	if len(stats) == 0 {
		return []string{"No data available."}, nil
	}

	return stats, nil
}

// Sets the specified user's status to the given value
func setStatusUnix(ctx context.Context, username string, status int) error {
	username = strings.ToLower(username)

	var exists bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL)", username).Scan(&exists)
	if err != nil {
		return err
	}

	if exists {
		_, err = db.ExecContext(ctx, "UPDATE users SET status = ? WHERE username = ? AND deleted_at IS NULL", status, username)
	} else {
		_, err = db.ExecContext(ctx, "INSERT INTO users (username, status) VALUES (?, ?)", username, status)
	}

	return err
}

// Deletes the specified user from the database
func deleteUser(ctx context.Context, username string) error {
	username = strings.ToLower(username)
	result, err := db.ExecContext(ctx, "UPDATE users SET deleted_at = ? WHERE username = ? AND deleted_at IS NULL", time.Now().Unix(), username)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("user @%s not found", username)
	}

	return nil
}

func restoreUser(ctx context.Context, username string) error {
	username = strings.ToLower(username)
	result, err := db.ExecContext(ctx, "UPDATE users SET deleted_at = NULL WHERE username = ?", username)
	if err != nil {
		return err
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("user @%s not found", username)
	}

	return nil
}

// Add new function to ensure user exists in database
func ensureUserExists(ctx context.Context, username string) error {
	if username == "" {
		return nil // Skip if username is empty
	}

	username = strings.ToLower(username)
	var exists bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL)", username).Scan(&exists)
	if err != nil {
		return err
	}

	nowSub3Days := time.Now().Add(3 * -24 * time.Hour).Unix()

	if !exists {
		_, err = db.ExecContext(ctx, "INSERT INTO users (username, status) VALUES (?, ?)", username, nowSub3Days)
		if err != nil {
			return err
		}
		log.Printf("Added new user @%s to database", username)
	}
	return nil
}

func setStravaName(ctx context.Context, username string, stravaName string) error {
	username = strings.ToLower(username)

	// Check if user exists
	var exists bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL)", username).Scan(&exists)
	if err != nil {
		return fmt.Errorf("error checking user existence: %v", err)
	}

	if exists {
		// Update existing user
		_, err = db.ExecContext(ctx, "UPDATE users SET strava_name = ? WHERE username = ? AND deleted_at IS NULL", stravaName, username)
	} else {
		nowSub3Days := time.Now().Add(3 * -24 * time.Hour).Unix()
		// Create new user with strava_name
		_, err = db.ExecContext(ctx, "INSERT INTO users (username, strava_name, status) VALUES (?, ?, ?)", username, stravaName, nowSub3Days)
	}

	if err != nil {
		return fmt.Errorf("error setting strava name: %v", err)
	}
	return nil
}

func setStravaID(ctx context.Context, username string, stravaID string) error {
	username = strings.ToLower(username)

	// Check if user exists
	var exists bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL)", username).Scan(&exists)
	if err != nil {
		return fmt.Errorf("error checking user existence: %v", err)
	}

	if exists {
		// Update existing user
		_, err = db.ExecContext(ctx, "UPDATE users SET strava_id_text = ? WHERE username = ? AND deleted_at IS NULL", stravaID, username)
	} else {
		nowSub3Days := time.Now().Add(3 * -24 * time.Hour).Unix()
		// Create new user with strava_name
		_, err = db.ExecContext(ctx, "INSERT INTO users (username, strava_id_text, status) VALUES (?, ?, ?)", username, stravaID, nowSub3Days)
	}

	if err != nil {
		return fmt.Errorf("error setting strava id: %v", err)
	}
	return nil
}

func getAllUsers(ctx context.Context) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT username FROM users WHERE deleted_at IS NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []string
	for rows.Next() {
		var username string
		err := rows.Scan(&username)
		if err != nil {
			return nil, err
		}
		users = append(users, username)
	}

	return users, nil
}

const timeFormat = "02 Jan 2006 03:04PM MST"

var (
	previewIgURL    = "kkinstagram.com"
	previewIgUrlMtx sync.RWMutex
)

func main() {
	parseConfig()
	initDB()
	defer db.Close()

	bot, err := tgbotapi.NewBotAPI(botToken)
	if err != nil {
		log.Panic(err)
	}
	bot.Debug = verbose

	// Create context with cancellation for shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create a cron instance and start it
	c := startDailyIncrementJob(ctx, bot)
	defer c.Stop() // Ensure cron jobs are stopped on shutdown

	// Create channel for shutdown signals
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	u := tgbotapi.NewUpdate(0)
	u.Timeout = 60
	updates := bot.GetUpdatesChan(u)

	setRegex := regexp.MustCompile(`^/set @(\w+) (.+)$`)
	deleteRegex := regexp.MustCompile(`^/delete @(\w+)$`)
	restoreRegex := regexp.MustCompile(`^/restore @(\w+)$`)
	setoranRegex := regexp.MustCompile(`(?i).*(?:https://(?:strava\.app\.link/\w+|www\.strava\.com/activities/\d+)).*`)
	urlRegex := regexp.MustCompile(`https://(?:strava\.app\.link/\w+|www\.strava\.com/activities/\d+)`)
	nameRegex := regexp.MustCompile(`^/name @(\w+) (.+)$`)
	idRegex := regexp.MustCompile(`^/id @(\w+) (\d+)$`)
	setByLinkRegex := regexp.MustCompile(`^/sbl @(\w+) (.+)$`)
	ig := regexp.MustCompile(`^/ig ([a-z.]+)$`)
	trail := regexp.MustCompile(`^/trail (\w+)$`)

	// Create a channel to signal when message processing is done
	done := make(chan struct{})

	// Handle messages in a separate goroutine
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				log.Println("Shutting down message handler...")
				return
			case update, ok := <-updates:
				if !ok {
					return
				}
				if update.Message == nil {
					continue
				}

				if chatID != update.Message.Chat.ID {
					continue
				}

				userID := update.Message.From.ID
				text := update.Message.Text
				if text == "/all" {
					if !isAdmin(bot, chatID, userID) {
						continue
					}

					users, err := getAllUsers(ctx)
					if err != nil {
						log.Println("Error getting all users: ", err)
						continue
					}

					messageText := "PING All users:\n"
					for _, user := range users {
						messageText += "@" + user + " "
					}

					msg := tgbotapi.NewMessage(chatID, messageText)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if strings.Contains(update.Message.Text, "https://www.instagram.com/") {
					ddinstagramURL := ConvertToDDInstagramURL(update.Message.Text)
					if ddinstagramURL == "" {
						continue
					}

					msg := tgbotapi.NewMessage(chatID, ddinstagramURL)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if strings.Contains(update.Message.Text, "https://x.com/") {
					vxtwitterURL := ConvertToVXTwitterURL(update.Message.Text)
					if vxtwitterURL == "" {
						continue
					}

					msg := tgbotapi.NewMessage(chatID, vxtwitterURL)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if match := trail.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					poll := createTrailPooling(ctx, chatID, threadID, match[1])
					bot.Send(poll)
					continue
				}

				// Ensure user exists in database when they send a message
				username := update.Message.From.UserName
				if err := ensureUserExists(ctx, username); err != nil {
					log.Printf("Error ensuring user exists: %v", err)
				}

				if update.Message.ReplyToMessage == nil {
					continue
				}

				if update.Message.ReplyToMessage.ForumTopicCreated == nil {
					continue
				}

				// Handle group topic change
				if update.Message.ReplyToMessage.MessageThreadId != threadID {
					continue
				}

				if match := setByLinkRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1]

					// Extract the URL using the global regex
					activityURL := urlRegex.FindString(match[2])

					meta, err := validateActivity(ctx, activityURL, username)
					if err != nil {
						log.Println("Error validating activity: ", err)
						msg := tgbotapi.NewMessage(chatID, "Error validating activity. Error: "+err.Error())
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					if meta != nil {
						err := resetStatus(ctx, username, meta.Status, *meta)
						if err != nil {
							msg := tgbotapi.NewMessage(chatID, "Error resetting status. Error: "+err.Error())
							msg.MessageThreadId = update.Message.MessageThreadId
							bot.Send(msg)
							continue
						}

						payload := `Selamat @%s! Status kamu sudah direset.

Tetap semangat berolahraga! 💪

%s %s
📅 %s
📏 %.02f km
⏱️ %s /km
⌛ %s
⛰ %.02f m

❤️ %s (avg)
🔥 %s kcal

👟 %s
⌚ %s`
						m := fmt.Sprintf(
							payload,
							username,
							SportTypeIcon(meta.SportType),
							meta.ActivityName,
							time.Unix(int64(meta.Status), 0).In(location).Format(timeFormat),
							meta.DistanceMeter/1000,
							meta.Pace,
							meta.ElapsedTime,
							meta.ElevationGain,
							meta.AvgHR,
							meta.Calories,
							meta.Gear,
							meta.Device,
						)

						if meta.SportType != "run" && meta.SportType != "trailrun" && meta.SportType != "walk" && meta.SportType != "hike" { // its for workout
							payload := `Selamat @%s! Status kamu sudah direset.

Tetap semangat berolahraga! 💪

%s %s
📅 %s
⌛ %s

❤️ %s (avg)
💓 %s (max)
🔥 %s kcal`
							m = fmt.Sprintf(payload,
								username,
								SportTypeIcon(meta.SportType),
								meta.ActivityName,
								time.Unix(int64(meta.Status), 0).In(location).Format(timeFormat),
								meta.ElapsedTime,
								meta.AvgHR,
								meta.MaxHR,
								meta.Calories,
							)
						}

						msg := tgbotapi.NewMessage(chatID, m)

						msg.MessageThreadId = update.Message.MessageThreadId
						_, err = bot.Send(msg)
						if err != nil {
							log.Println("Error sending message: ", err)
							msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("Terjadi kesalahan saat mengirim pesan: %v\n\nTapi tenang saja, status kamu sudah direset. Silahkan kirim link aktivitas Strava untuk mereset status lagi.", err))
							msg.MessageThreadId = update.Message.MessageThreadId
							_, err = bot.Send(msg)
							if err != nil {
								log.Println("Error sending second message: ", err)
							}
							continue
						}

						resp, err := http.Get(meta.ImageUrl)
						if err != nil {
							log.Println("Error getting photo: ", err)
							continue
						}

						body, err := io.ReadAll(resp.Body)
						if err != nil {
							log.Println("Error reading photo: ", err)
							resp.Body.Close()
							continue
						}
						resp.Body.Close()

						photo := tgbotapi.NewPhoto(chatID, tgbotapi.FileBytes{Name: uuid.NewString() + ".jpg", Bytes: body})
						photo.MessageThreadId = update.Message.MessageThreadId
						_, err = bot.Send(photo)
						if err != nil {
							log.Println("Error sending photo: ", err)
						}

					} else {
						msg := tgbotapi.NewMessage(chatID, "Activity tidak valid atau sudah lebih dari 2 hari yang lalu.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
					}

					continue
				}

				if match := ig.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					previewIgUrlMtx.Lock()
					previewIgURL = match[1]
					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ Preview Instagram URL telah diupdate menjadi: %s", previewIgURL))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					previewIgUrlMtx.Unlock()
					continue
				}

				if match := restoreRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1]
					err := restoreUser(ctx, username)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("Error: %v", err))
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ User @%s telah direstore dari database", username))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if match := setRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1]

					status, err := time.Parse(timeFormat, match[2])
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Invalid status value. Please provide a valid number.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					err = setStatusUnix(ctx, username, int(status.Unix()))
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error setting status.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ Status @%s telah diset ke: %s", username, status.Format(timeFormat)))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if match := deleteRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1]
					err := deleteUser(ctx, username)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("Error: %v", err))
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ User @%s telah dihapus dari database", username))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if text == "/stats" {
					stats, err := getTopStats(ctx)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error retrieving statistics.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					var messageText string
					if len(stats) == 0 || (len(stats) == 1 && stats[0] == "No data available.") {
						messageText = "🎉 Selamat! Semua user sudah SetoRan (Setor Keringatan)!"
					} else {
						messageText = "📊 Statistik SetoRan (Setor Keringatan):\n\n" +
							"Berikut adalah daftar user yang belum SetoRan (Setor Keringatan) dalam waktu 3 hari atau lebih:\n" +
							strings.Join(stats, "\n") +
							"\n\nJangan lupa kirim link aktivitas Strava untuk mereset status ya! 💪"
					}

					msg := tgbotapi.NewMessage(chatID, messageText)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if text == "/distances" {
					msgText, err := getDistance(ctx, false, false)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error retrieving distance.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					msg := tgbotapi.NewMessage(chatID, msgText)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if text == "/elevations" {
					msgText, err := getDistance(ctx, false, true)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error retrieving distance.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					msg := tgbotapi.NewMessage(chatID, msgText)
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if strings.HasPrefix(text, "/follow @") {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					username := strings.TrimPrefix(text, "/follow @")
					err := follow(ctx, username)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error following user. Error: "+err.Error())
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ User @%s telah diikuti", username))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if strings.HasPrefix(text, "/antek-aseng ") {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					newCsrfToken := strings.TrimPrefix(text, "/antek-aseng ")
					err := setCsrfToken(newCsrfToken)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error antek-aseng user.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, "✅ Data sudah diupdate bos!")
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if strings.HasPrefix(text, "/sess ") {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					newSession := strings.TrimPrefix(text, "/sess ")
					err := setSession(newSession)
					if err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error antek-aseng user.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}
					msg := tgbotapi.NewMessage(chatID, "✅ Data sudah diupdate bos!")
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if match := nameRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1]   // First capture group: the username
					stravaName := match[2] // Second capture group: the Strava name

					if err := setStravaName(ctx, username, stravaName); err != nil {
						msg := tgbotapi.NewMessage(chatID, "Error updating Strava name.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ Strava name untuk @%s telah diupdate menjadi: %s", username, stravaName))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}

				if match := idRegex.FindStringSubmatch(text); match != nil {
					if !isAdmin(bot, chatID, userID) {
						msg := tgbotapi.NewMessage(chatID, "You must be an admin to use this command.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					username := match[1] // First capture group: the username
					stravaID := match[2] // Second capture group: the Strava name

					if err := setStravaID(ctx, username, stravaID); err != nil {
						log.Println("Error updating Strava id: ", err)
						msg := tgbotapi.NewMessage(chatID, "Error updating Strava id.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("✅ Strava id untuk @%s telah diupdate menjadi: %s", username, stravaID))
					msg.MessageThreadId = update.Message.MessageThreadId
					bot.Send(msg)
					continue
				}
				if text == "/help" {
					helpText := `🤖 *Daftar Perintah*

*Untuk Semua Pengguna:*
• /stats - Tampilkan daftar pengguna yang belum SetoRan dalam waktu 3 hari atau lebih
• /help - Tampilkan pesan bantuan ini
• Post link Strava - Reset status dengan mengirim link aktivitas Strava (maksimal 2 hari yang lalu)

*Khusus Admin:*
• /set @username <02 Jan 2006 15:04:05 MST> - Atur status pengguna ke waktu tertentu
• /name @username <nama_strava> - Update nama Strava pengguna
• /delete @username - Hapus pengguna dari database
• /restore @username - Mengembalikan pengguna yang telah dihapus
• /sbl @username <link_strava> - Reset status pengguna lain menggunakan link Strava

Bot akan otomatis:
• Mengirim pengingat pada jam 8 pagi WIB untuk pengguna dengan status ≥ 3 hari

_Catatan: Gunakan perintah hanya di thread yang ditentukan._`

					msg := tgbotapi.NewMessage(chatID, helpText)
					msg.MessageThreadId = update.Message.MessageThreadId
					msg.ParseMode = "Markdown"
					bot.Send(msg)
					continue
				}

				if match := setoranRegex.FindString(text); match != "" {
					// Extract the URL using the global regex
					activityURL := urlRegex.FindString(match)

					meta, err := validateActivity(ctx, activityURL, username)
					if err != nil {
						log.Println("Error validating activity: ", err)
						msg := tgbotapi.NewMessage(chatID, "Error validating activity. Error: "+err.Error())
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
						continue
					}

					if meta != nil {
						username := update.Message.From.UserName
						err := resetStatus(ctx, username, meta.Status, *meta)
						if err != nil {
							msg := tgbotapi.NewMessage(chatID, "Error resetting status. Error: "+err.Error())
							msg.MessageThreadId = update.Message.MessageThreadId
							bot.Send(msg)
							continue
						}

						payload := `Selamat @%s! Status kamu sudah direset.

Tetap semangat berolahraga! 💪

%s %s
📅 %s
📏 %.02f km
⏱️ %s /km
⌛ %s
⛰ %.02f m

❤️ %s (avg)
🔥 %s kcal

👟 %s
⌚ %s`
						m := fmt.Sprintf(
							payload,
							username,
							SportTypeIcon(meta.SportType),
							meta.ActivityName,
							time.Unix(int64(meta.Status), 0).In(location).Format(timeFormat),
							meta.DistanceMeter/1000,
							meta.Pace,
							meta.ElapsedTime,
							meta.ElevationGain,
							meta.AvgHR,
							meta.Calories,
							meta.Gear,
							meta.Device,
						)

						if meta.SportType != "run" && meta.SportType != "trailrun" && meta.SportType != "walk" && meta.SportType != "hike" { // its for workout
							payload := `Selamat @%s! Status kamu sudah direset.

Tetap semangat berolahraga! 💪

%s %s
📅 %s
⌛ %s

❤️ %s (avg)
💓 %s (max)
🔥 %s kcal`
							m = fmt.Sprintf(payload,
								username,
								SportTypeIcon(meta.SportType),
								meta.ActivityName,
								time.Unix(int64(meta.Status), 0).In(location).Format(timeFormat),
								meta.ElapsedTime,
								meta.AvgHR,
								meta.MaxHR,
								meta.Calories,
							)
						}

						msg := tgbotapi.NewMessage(chatID, m)
						msg.MessageThreadId = update.Message.MessageThreadId
						_, err = bot.Send(msg)
						if err != nil {
							log.Println("Error sending message: ", err)
							msg := tgbotapi.NewMessage(chatID, fmt.Sprintf("Terjadi kesalahan saat mengirim pesan: %v\n\nTapi tenang saja, status kamu sudah direset. Silahkan kirim link aktivitas Strava untuk mereset status lagi.", err))
							msg.MessageThreadId = update.Message.MessageThreadId
							_, err = bot.Send(msg)
							if err != nil {
								log.Println("Error sending second message: ", err)
							}
							continue
						}

						resp, err := http.Get(meta.ImageUrl)
						if err != nil {
							log.Println("Error getting photo: ", err)
							continue
						}

						body, err := io.ReadAll(resp.Body)
						if err != nil {
							log.Println("Error reading photo: ", err)
							resp.Body.Close()
							continue
						}
						resp.Body.Close()

						photo := tgbotapi.NewPhoto(chatID, tgbotapi.FileBytes{Name: uuid.NewString() + ".jpg", Bytes: body})
						photo.MessageThreadId = update.Message.MessageThreadId
						_, err = bot.Send(photo)
						if err != nil {
							log.Println("Error sending photo: ", err)
						}
					} else {
						msg := tgbotapi.NewMessage(chatID, "Activity tidak valid atau sudah lebih dari 2 hari yang lalu.")
						msg.MessageThreadId = update.Message.MessageThreadId
						bot.Send(msg)
					}
					continue
				}
			}
		}
	}()

	// Wait for shutdown signal
	<-shutdown
	log.Println("Shutdown signal received, starting graceful shutdown...")

	// Cancel context to stop message processing
	cancel()

	// Wait for message processing to complete with timeout
	shutdownTimeout := time.After(10 * time.Second)
	select {
	case <-done:
		log.Println("Message handler shut down successfully")
	case <-shutdownTimeout:
		log.Println("Shutdown timed out waiting for message handler")
	}

	log.Println("Application shutdown complete")
}

var re = regexp.MustCompile(`/activities/(\d+)`)

func ExtractStravaActivityURL(shareableURL string) (string, error) {
	// Look for the pattern /activities/NUMBER in the URL
	match := re.FindStringSubmatch(shareableURL)

	if len(match) < 2 {
		return "", fmt.Errorf("no activity ID found in URL")
	}

	// Construct the base Strava activity URL
	activityID := match[1]
	baseURL := "https://www.strava.com/activities/" + activityID

	return baseURL, nil
}

func validateActivity(ctx context.Context, activityURL string, username string) (meta *Activity, err error) {
	username = strings.ToLower(username)
	row := db.QueryRowContext(ctx, "SELECT strava_name, strava_id_text FROM users WHERE username = ? AND deleted_at IS NULL", username)
	var stravaName sql.NullString
	var stravaID sql.NullString
	err = row.Scan(&stravaName, &stravaID)
	if err != nil {
		return
	}

	return crawlling(activityURL, stravaName.String, stravaID.String)
}

var (
	regexPageView     *regexp.Regexp
	regexToJson       *regexp.Regexp
	regexPageProps    *regexp.Regexp
	regexStaticMapUrl *regexp.Regexp
	regexAthlete      *regexp.Regexp
)

func crawlling(activityURL, stravaName string, stravaID string) (meta *Activity, extErr error) {
	type pageViewActivity struct {
		Distance          float64 `json:"distance"`
		ElevGain          float64 `json:"elev_gain"`
		MovingTime        int     `json:"moving_time"`
		Calories          float64 `json:"calories"`
		Trainer           bool    `json:"trainer"`
		WorkoutType       int     `json:"workout_type"`
		UseTimerTime      bool    `json:"use_timer_time"`
		AvgSpeed          float64 `json:"avg_speed"`
		AvgHr             float64 `json:"avg_hr"`
		AvgTemp           int     `json:"avg_temp"`
		AvgCadence        float64 `json:"avg_cadence"`
		SpeedUnit         string  `json:"speedUnit"`
		BeesAdpMfeURL     string  `json:"beesAdpMfeUrl"`
		ActivityAthleteID int     `json:"activityAthleteId"`
	}

	sync.OnceFunc(func() {
		regexPageView = regexp.MustCompile(`pageView\.activity\(\)\.set\((\{[\s\S]*?\})\)`)
		regexPageProps = regexp.MustCompile(`var\s+pageProps\s*=\s*(\{.*?\});`)
		regexStaticMapUrl = regexp.MustCompile(`\.staticMapUrl\('([^']+)'\)`)
		regexAthlete = regexp.MustCompile(`new\s+Strava\.Models\.Athlete\((\{[\s\S]*?\})\)`)

		regexToJson = regexp.MustCompile(`([{,]\s*)([a-zA-Z0-9_]+)\s*:`)
	})()

	// if strings.Contains(activityURL, "strava.app.link") {
	// 	return nil, fmt.Errorf("strava.app.link is not supported, please use www.strava.com instead")
	// }

	c2 := colly.NewCollector(
		colly.AllowedDomains("www.strava.com"),
	)

	c2.OnRequest(func(r *colly.Request) {
		// You can set any header here
		r.Headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36")
		r.Headers.Set("upgrade-insecure-requests", "1") // Add another custom header
		r.Headers.Set("Cookie", "_strava4_session="+sessToken+";")
	})

	// triggered when the scraper encounters an error
	c2.OnError(func(_ *colly.Response, err error) {
		extErr = err
		fmt.Println("Something went wrong: ", err)
	})

	meta = new(Activity)

	type PageProps struct {
		ActivityID        int    `json:"activity_id"`
		ActivityType      string `json:"activity_type"`
		ActivityAthleteID int    `json:"activity_athlete_id"`
		SegmentsShowing   bool   `json:"segments_showing"`
	}

	var isValidUser bool

	// extract athlete ID and name
	c2.OnHTML("script", func(e *colly.HTMLElement) {
		match := regexPageProps.FindStringSubmatch(e.Text)
		if len(match) < 2 {
			return
		}

		jsonStr := match[1]

		var props PageProps
		err := json.Unmarshal([]byte(jsonStr), &props)
		if err != nil {
			fmt.Println("json error:", err)
			return
		}

		if strconv.Itoa(props.ActivityAthleteID) != stravaID {
			extErr = fmt.Errorf("activity athlete id not found")
			return
		}

		isValidUser = true

		if stravaID != strconv.Itoa(props.ActivityAthleteID) {
			meta.ActivityID = strconv.Itoa(props.ActivityID)
			return
		}

		meta.ActivityID = strconv.Itoa(props.ActivityID)
		meta.SportType = strings.ToLower(props.ActivityType)
	})

	// only on RUN
	c2.OnHTML("script", func(e *colly.HTMLElement) {
		match := regexPageView.FindStringSubmatch(e.Text)
		if len(match) < 2 {
			return
		}

		jsObj := match[1]

		// convert JS object to JSON
		jsObj = strings.ReplaceAll(jsObj, "\n", "")
		jsObj = regexToJson.ReplaceAllString(jsObj, `$1"$2":`)

		var data pageViewActivity
		err := json.Unmarshal([]byte(jsObj), &data)
		if err != nil {
			fmt.Println("2. json error:", err)
			return
		}

		if strconv.Itoa(data.ActivityAthleteID) != stravaID && !isValidUser {
			return
		}

		if meta.SportType == "" {
			meta.SportType = "run"
		}
		meta.DistanceMeter = data.Distance
		if meta.ElevationGain == 0 {
			meta.ElevationGain = data.ElevGain
		}
		meta.AvgHR = fmt.Sprintf("%.2f", data.AvgHr)
	})

	type Stats struct {
		AvgHR       string
		MaxHR       string
		Calories    string
		Temperature string
		ElapsedTime string
	}
	// Only on Workout
	c2.OnHTML("table.unstyled tr", func(e *colly.HTMLElement) {
		label := strings.TrimSpace(e.ChildText("th"))

		switch label {
		case "Heart Rate":
			meta.AvgHR = strings.TrimSpace(e.ChildText("td:nth-child(2)"))
			meta.MaxHR = strings.TrimSpace(e.ChildText("td:nth-child(3)"))
		case "Calories":
			meta.Calories = strings.TrimSpace(e.ChildText("td"))
		case "Temperature":
			meta.Temperature = strings.TrimSpace(e.ChildText("td"))
		case "Elapsed Time":
			meta.ElapsedTime = strings.TrimSpace(e.ChildText("td"))
			meta.ElapsedTime = fixMetaElapsedTime(meta.ElapsedTime)
		}

		if meta.SportType == "" {
			meta.SportType = "workout"
		}
	})

	type Athlete struct {
		ID                     int    `json:"id"`
		LoggedIn               bool   `json:"logged_in"`
		DisplayName            string `json:"display_name"`
		FirstName              string `json:"first_name"`
		LastName               string `json:"last_name"`
		Premium                bool   `json:"premium"`
		HasPowerAnalysisAccess bool   `json:"has_power_analysis_access"`
		PhotoLarge             string `json:"photo_large"`
		Photo                  string `json:"photo"`
		Badge                  string `json:"badge"`
		MeasurementPreference  string `json:"measurement_preference"`
		WeightMeasurementUnit  string `json:"weight_measurement_unit"`
		Type                   int    `json:"type"`
		MemberType             string `json:"member_type"`
		DisplayLocation        string `json:"display_location"`
		Gender                 string `json:"gender"`
		Geo                    struct {
			City    string    `json:"city"`
			State   string    `json:"state"`
			Country string    `json:"country"`
			LatLng  []float64 `json:"lat_lng"`
		} `json:"geo"`
		HasLeaderboardsAccess     bool `json:"has_leaderboards_access"`
		HasPaceZoneAnalysisAccess bool `json:"has_pace_zone_analysis_access"`
		IsSegmentsRestricted      bool `json:"is_segments_restricted"`
		IsTrialEligible           bool `json:"is_trial_eligible"`
	}

	c2.OnHTML("script", func(e *colly.HTMLElement) {
		script := e.Text

		// Extract static map URL
		if m := regexStaticMapUrl.FindStringSubmatch(script); len(m) > 1 {
			meta.ImageUrl = m[1]
		}

		// Extract athlete JSON
		if m := regexAthlete.FindStringSubmatch(script); len(m) > 1 {

			jsonStr := m[1]

			var athlete Athlete
			err := json.Unmarshal([]byte(jsonStr), &athlete)
			if err != nil {
				fmt.Println("JSON error:", err)
				return
			}

			meta.TimeZone = getUTCOffset(f.GetTimezoneName(athlete.Geo.LatLng[1], athlete.Geo.LatLng[0]))
		}
	})

	c2.OnHTML("div.details-container", func(e *colly.HTMLElement) {
		activityTime := strings.TrimSpace(e.ChildText("time"))
		activityName := strings.TrimSpace(e.ChildText("h1.activity-name"))

		meta.ActivityName = activityName
		meta.ActivityDate = activityTime

		fmt.Printf("meta.TimeZone: %v\n", meta.TimeZone)

		layout := "3:04 PM on Monday, January 2, 2006 Z07:00"

		t, err := time.Parse(layout, activityTime+" "+meta.TimeZone)
		if err != nil {
			extErr = err
			return
		}

		meta.Status = int(t.Unix())
	})

	type ActivityStats struct {
		Distance    string
		ElapsedTime string
		Elevation   string
		FeelsLike   string
		Device      string
		Gear        string
	}

	c2.OnHTML("div.activity-stats", func(e *colly.HTMLElement) {
		var stats ActivityStats

		// Distance
		stats.Distance = strings.TrimSpace(
			e.ChildText("ul.inline-stats li:nth-child(1) strong"),
		)

		// Elevation
		e.ForEach("div.more-stats .row", func(_ int, row *colly.HTMLElement) {
			row.ForEach(".spans5", func(i int, labelEl *colly.HTMLElement) {
				label := strings.TrimSpace(labelEl.Text)

				value := strings.TrimSpace(
					row.DOM.Find(".spans3").Eq(i).Text(),
				)

				switch label {
				case "Elevation":
					v := strings.Fields(value)[0]
					elevationGain, _ := strconv.ParseFloat(v, 64)
					if elevationGain > 0 {
						meta.ElevationGain = elevationGain
					}
				case "Calories":
					meta.Calories = value
				case "Elapsed Time":
					meta.ElapsedTime = value
				}
			})
		})

		// Feels like temperature
		e.ForEach(".weather-stat", func(_ int, w *colly.HTMLElement) {
			label := strings.TrimSpace(w.ChildText(".weather-label"))

			if label == "Feels like" {
				meta.FeelsLike = strings.TrimSpace(w.ChildText(".weather-value"))
			}
		})

		// Device
		meta.Device = strings.TrimSpace(
			e.ChildText(".device-section .device"),
		)

		// Gear
		meta.Gear = strings.TrimSpace(
			e.ChildText(".gear-name"),
		)
	})

	if strings.Contains(activityURL, "www.strava.com") {
		c2.Visit(activityURL)

		meta.ElapsedTime = fixMetaElapsedTime(meta.ElapsedTime)
		elapsedTimes := strings.Split(meta.ElapsedTime, ":")
		timeZero := 0
		hourSecond, _ := strconv.Atoi(elapsedTimes[0])
		minuteSecond, _ := strconv.Atoi(elapsedTimes[1])
		secondSecond, _ := strconv.Atoi(elapsedTimes[2])
		timeZero = hourSecond*3600 + minuteSecond*60 + secondSecond

		paceMinute, paceSecond := GetPacePerKm(timeZero, meta.DistanceMeter/1000)
		meta.Pace = fmt.Sprintf("%02d:%02d", paceMinute, paceSecond)

		meta.Status += timeZero
		return
	}

	// instantiate a new collector object
	c := colly.NewCollector(
		colly.AllowedDomains("strava.app.link"),
	)

	// triggered when a CSS selector matches an element
	c.OnHTML(".secondary-action", func(e *colly.HTMLElement) {
		activityURL, err := ExtractStravaActivityURL(e.Attr("href"))
		if err != nil {
			fmt.Println("Error extracting Strava activity URL: ", err)
		}

		c2.Visit(activityURL)
	})

	// open the target URL
	c.Visit(activityURL)

	meta.ElapsedTime = fixMetaElapsedTime(meta.ElapsedTime)
	elapsedTimes := strings.Split(meta.ElapsedTime, ":")
	timeZero := 0
	hourSecond, _ := strconv.Atoi(elapsedTimes[0])
	minuteSecond, _ := strconv.Atoi(elapsedTimes[1])
	secondSecond, _ := strconv.Atoi(elapsedTimes[2])
	timeZero = hourSecond*3600 + minuteSecond*60 + secondSecond

	paceMinute, paceSecond := GetPacePerKm(timeZero, meta.DistanceMeter/1000)
	meta.Pace = fmt.Sprintf("%02d:%02d", paceMinute, paceSecond)

	meta.Status += timeZero
	return
}

func getUTCOffset(tzName string) string {
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return "Error: Invalid timezone"
	}

	now := time.Now().In(loc)
	_, offset := now.Zone()

	// Return "Z" if offset is 0 (UTC)
	if offset == 0 {
		return "Z"
	}

	// Format the offset as +HHMM or -HHMM
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}

	hours := offset / 3600
	minutes := (offset % 3600) / 60

	return fmt.Sprintf("%s%02d:%02d", sign, hours, minutes)
}

// ExtractTime takes a total number of seconds and returns the equivalent
// hours, minutes, and remaining seconds
func ExtractTime(totalSeconds int) (hours, minutes, seconds int) {
	// Calculate hours
	hours = totalSeconds / 3600

	// Calculate remaining seconds after extracting hours
	totalSeconds %= 3600

	// Calculate minutes
	minutes = totalSeconds / 60

	// Calculate remaining seconds after extracting minutes
	seconds = totalSeconds % 60

	return hours, minutes, seconds
}

func GetPacePerKm(seconds int, distanceKm float64) (minutes int, remainingSeconds int) {
	if distanceKm <= 0 {
		return 0, 0 // Avoid division by zero or negative values
	}

	// Calculate total seconds per kilometer
	secondsPerKm := float64(seconds) / distanceKm

	// Convert to minutes and seconds
	minutes = int(secondsPerKm) / 60
	remainingSeconds = int(math.Round(secondsPerKm)) % 60

	return minutes, remainingSeconds
}

func ConvertToDDInstagramURL(instagramURL string) (url string) {
	previewIgUrlMtx.RLock()
	previewIgURL := previewIgURL
	previewIgUrlMtx.RUnlock()
	// Replace instagram with ddinstagram
	url = strings.Replace(instagramURL, "instagram.com", previewIgURL, 1)
	var prefix string
	if !strings.HasPrefix(previewIgURL, "www.") {
		prefix = "www."
	}

	// Remove everything before https://www.instagramez.com
	if idx := strings.Index(url, "https://"+prefix+previewIgURL); idx != -1 {
		url = "Preview: " + url[idx:]
	}

	// Remove everything after ?
	if idx := strings.Index(url, "?"); idx != -1 {
		if url[idx-1] == '/' {
			url = url[:idx-1]

			ss := strings.Split(strings.Replace(url, "Preview: https://", "", 1), "/")
			if len(ss) == 2 {
				return ""
			}
			return
		}

		url = url[:idx]

		ss := strings.Split(strings.Replace(url, "Preview: https://", "", 1), "/")
		if len(ss) == 2 {
			return ""
		}
		return
	}

	return
}

func ConvertToVXTwitterURL(twitterURL string) (url string) {
	// Replace x.com with vxtwitter.com
	url = strings.Replace(twitterURL, "x.com", "vxtwitter.com", 1)

	// Remove everything before https://www.vxtwitter.com
	if idx := strings.Index(url, "https://www.vxtwitter.com"); idx != -1 {
		url = "Preview: " + url[idx:]
	}

	// Remove everything after ?
	if idx := strings.Index(url, "?"); idx != -1 {
		if url[idx-1] == '/' {
			url = url[:idx-1]

			ss := strings.Split(strings.Replace(url, "Preview: https://", "", 1), "/")
			if len(ss) == 2 {
				return ""
			}
			return
		}

		url = url[:idx]

		ss := strings.Split(strings.Replace(url, "Preview: https://", "", 1), "/")
		if len(ss) == 2 {
			return ""
		}
		return
	}

	return
}

func getDistance(ctx context.Context, isFInal bool, isElevation bool) (msg string, err error) {
	q := "SELECT username, distance, elevation_gain FROM users WHERE deleted_at IS NULL and distance > 0 ORDER BY distance DESC"
	if isElevation {
		q = "SELECT username, distance, elevation_gain FROM users WHERE deleted_at IS NULL and elevation_gain > 0 ORDER BY elevation_gain DESC"
	}

	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return
	}
	defer rows.Close()

	var first float64
	var count int

	msg = "🏃 SIAPA YANG PALING JAUH MINGGU INI? INI DIA RANKINGNYA! 🏃\n"
	if isElevation {
		msg = "🏃 SIAPA YANG PALING `ELEVATION JUNKIES` MINGGU INI? INI DIA RANKINGNYA! 🏃\n"
	}
	if isFInal {
		msg = "🏁 FINAL DISTANCE - HASIL AKHIR MINGGU INI 🏁\n"
	}

	for rows.Next() {
		var username string
		var distance float64
		var elevationGain float64
		err = rows.Scan(&username, &distance, &elevationGain)
		if err != nil {
			return
		}
		distance = distance / 1000 // convert to km
		if first == 0 {
			first = distance
		}
		// add message like bar based on percentage from first person
		percentage := distance / first
		multiple := int(percentage * 10)
		if multiple < 0 {
			multiple = 0
		}
		bar := fmt.Sprintf("|%s|", strings.Repeat("=", multiple))
		msg += fmt.Sprintf("%s %s: %.02fkm %.02fm", bar, username, distance, elevationGain)
		count++

		if count == 1 {
			msg += " (🏆)"
		}

		if count == 2 {
			msg += " (🥈)"
		}

		if count == 3 {
			msg += " (🥉)"
		}

		if count > 3 {
			msg += " (🏃)"
		}

		msg += "\n"
	}
	return
}

func isExistInSliceOfStrings(slice []string, str string) bool {
	for _, s := range slice {
		if s == str {
			return true
		}
	}
	return false
}

// SportTypeIcon returns an emoji icon for a Strava sport type.
// Sport types are from https://support.strava.com/hc/en-us/articles/216919407-Supported-Sport-Types-on-Strava
func SportTypeIcon(sportType string) string {
	key := strings.ToLower(strings.ReplaceAll(sportType, " ", ""))
	icons := map[string]string{
		// Foot sports
		"run": "🏃", "hike": "🥾", "trailrun": "🏃", "wheelchair": "♿", "walk": "🚶",
		// Cycle sports
		"ride": "🚴", "ebikeride": "🛵", "mountainbikeride": "🚵", "emountainbikeride": "🚵",
		"gravelride": "🚴", "velomobile": "🚴", "handcycle": "🦽",
		// Water sports
		"canoe": "🛶", "standuppaddling": "🏄", "kayak": "🛶", "surf": "🏄",
		"kitesurf": "🪁", "swim": "🏊", "rowing": "🚣", "windsurf": "🏄", "sailing": "⛵",
		// Winter sports
		"iceskate": "⛸️", "nordicski": "🎿", "alpineski": "⛷️", "snowboard": "🏂",
		"backcountryski": "🎿", "snowshoe": "🥾",
		// Other sports
		"golf": "⛳", "badminton": "🏸", "elliptical": "🏃", "eliptical": "🏃", // Strava typo
		"basketball": "🏀", "inlineskate": "🛼", "skateboard": "🛹", "tennis": "🎾",
		"stairstepper": "🪜", "padel": "🎾", "rockclimb": "🧗", "football": "⚽",
		"pickleball": "🎾", "weighttraining": "🏋️", "volleyball": "🏐", "rollerski": "🎿",
		"crossfit": "🏋️", "yoga": "🧘", "dance": "💃", "tabletennis": "🏓",
		"pilates": "🧘", "racquetball": "🎾", "hiit": "💪", "cricket": "🏏",
		"squash": "🎾", "workout": "💪",
	}
	if icon, ok := icons[key]; ok {
		return icon
	}
	return "🏃" // default
}

func createTrailPooling(ctx context.Context, chatID int64, threadID int, tanggal string) tgbotapi.SendPollConfig {
	poll := tgbotapi.NewPoll(chatID,
		fmt.Sprintf("Trail:\n%s\n\nSilahkan pilih trail yang akan kita lakukan minggu ini", tanggal),
		"Medas", "Merumatta", "Timponan", "Keteri", "Gn. Sasak", "Other (comment)")
	poll.IsAnonymous = false
	poll.IsClosed = false
	poll.MessageThreadId = threadID

	return poll
}

// fix elapsed time to 00:00:00 format
func fixMetaElapsedTime(elapsedTime string) string {
	switch len(elapsedTime) {
	case 1:
		elapsedTime = "00:00:0" + elapsedTime
	case 2:
		elapsedTime = "00:00:" + elapsedTime
	case 4:
		elapsedTime = "00:0" + elapsedTime
	case 5:
		elapsedTime = "00:" + elapsedTime
	case 7:
		elapsedTime = "0" + elapsedTime
	case 0:
		elapsedTime = "00:00:00"
	}
	return elapsedTime
}

func follow(ctx context.Context, username string) error {
	q := "SELECT strava_id_text FROM users WHERE username = ? AND deleted_at IS NULL"
	var stravaID string
	err := db.QueryRowContext(ctx, q, strings.ToLower(username)).Scan(&stravaID)
	if err != nil {
		return err
	}
	if stravaID == "" {
		return fmt.Errorf("strava id not found")
	}

	url := "https://www.strava.com/athletes/2048341307/follows"

	payload := []byte(`{
		"stm_source": "stm-source-follow-athletes-show",
		"follow": {
			"following_id": ` + stravaID + `,
			"follower_id": 2048341307
		}
	}`)

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(payload))
	if err != nil {
		return err
	}

	// headers
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36")
	req.Header.Set("X-CSRF-Token", csrfToken)

	// cookie
	req.AddCookie(&http.Cookie{
		Name:  "_strava4_session",
		Value: sessToken,
	})

	client := &http.Client{}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	_, err = io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != 200 {
		return fmt.Errorf("failed to follow user: %s", resp.Status)
	}

	return nil
}

var (
	csrfToken    = "99YLTNgbbwuG41ngRz2D31ejf8Wd5jNzmjZqExNmNjYEHC_OdCWAPthal5tEQyZbX1G_M0sQbfWGr_YmH5oamA"
	csrfTokenMtx sync.RWMutex
)

func setCsrfToken(newCsrfToken string) error {
	csrfTokenMtx.Lock()
	csrfToken = newCsrfToken
	csrfTokenMtx.Unlock()
	return nil
}

var (
	sessToken    = "on5a3epvqn6apch46pbnjs8dgbb2c1b1"
	sessTokenMtx sync.RWMutex
)

func setSession(newSession string) error {
	sessTokenMtx.Lock()
	sessToken = newSession
	sessTokenMtx.Unlock()
	return nil
}
