package gofortify

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var RDB *redis.Client

// ConnectRedis creates the redis client from Config and pings it.
// JWT_REDIS_DB defaults to 0 when empty.
func ConnectRedis() error {
	db := 0
	if Config.RedisDatabase != "" {
		parsed, err := strconv.Atoi(Config.RedisDatabase)
		if err != nil {
			return fmt.Errorf("gofortify: invalid JWT_REDIS_DB %q: %w", Config.RedisDatabase, err)
		}
		db = parsed
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     Config.RedisHost + ":" + Config.RedisPort,
		Password: Config.RedisPassword,
		DB:       db,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return fmt.Errorf("gofortify: cannot connect to redis: %w", err)
	}

	RDB = rdb
	return nil
}
