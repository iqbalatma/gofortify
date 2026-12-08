package gofortify

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisBlacklist struct {
	RedisClient *redis.Client
	Context     context.Context
}

func (rb *RedisBlacklist) Get(key string) (any, error) {
	val, err := rb.RedisClient.Get(rb.Context, key).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return val, nil
}

func (rb *RedisBlacklist) Set(key string, value any, expired time.Duration) error {
	return rb.RedisClient.Set(rb.Context, key, value, expired).Err()
}

func (rb *RedisBlacklist) Delete(key string) error {
	return rb.RedisClient.Del(rb.Context, key).Err()
}

func NewRedisBlacklist(RedisClient *redis.Client) *RedisBlacklist {
	return &RedisBlacklist{
		RedisClient: RedisClient,
		Context:     context.Background(),
	}
}
