"""Consume OpenAI SSE deltas without retaining the reasoning transcript."""
import json
import re
import time
from collections import deque

import requests

from maintenance.steps import UnitError


class Repetition(UnitError):
    """The reasoning stream is repeating long passages."""


class Detector:
    def __init__(self, threshold):
        self.threshold = threshold
        self.window = deque(maxlen=40)
        self.seen = set()
        self.run = 0
        self.partial = ""

    def feed(self, chunk):
        if not chunk or not self.threshold:
            return
        words = re.split(r"\s+", self.partial + chunk.lower())
        self.partial = words.pop()
        for word in words:
            if not word:
                continue
            self.window.append(hash(word))
            if len(self.window) < self.window.maxlen:
                continue
            key = hash(tuple(self.window))
            self.run = self.run + 1 if key in self.seen else 0
            self.seen.add(key)
            if self.run and self.run + self.window.maxlen - 1 >= self.threshold:
                raise Repetition("repeated reasoning")


def read(reply, deadline, threshold):
    detector = Detector(threshold)
    output, finish, usage = [], None, None
    for line in reply.iter_lines(chunk_size=512):
        if time.monotonic() >= deadline:
            raise requests.ReadTimeout()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            break
        packet = json.loads(data)
        if packet.get("error"):
            raise UnitError("stream failed")
        usage = packet.get("usage") or usage
        if not packet.get("choices"):
            continue
        choice = packet["choices"][0]
        finish = choice.get("finish_reason") or finish
        delta = choice.get("delta") or {}
        detector.feed(delta.get("reasoning_content") or delta.get("reasoning"))
        if delta.get("content"):
            output.append(delta["content"])
    if finish not in ("stop", "length"):
        raise UnitError("incomplete model stream")
    return {"usage": usage, "choices": [{"finish_reason": finish, "message": {"content": "".join(output)}}]}
