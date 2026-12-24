"""Optional Redis cache and queue, used when REDIS_URL is set."""
import json, os, queue

url = os.environ.get("REDIS_URL")
client = None
if url:
    import redis
    client = redis.Redis.from_url(url, decode_responses=True, socket_timeout=10)

class RedisQueue:
    key = "breachalert:jobs"
    def put(self, job):
        client.rpush(self.key, json.dumps(job))
    def get(self, timeout=1):
        item = client.blpop(self.key, timeout=max(timeout, 0.1))
        if not item:
            raise queue.Empty
        return tuple(json.loads(item[1]))
    def qsize(self):
        return client.llen(self.key)
    def empty(self):
        return not self.qsize()
