"""How a room is described. To add a room, copy one of the files in this folder and list it in __init__.py."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Q:
    id: str
    prompt: str
    kind: str = "text"          # text, choice, check, matrix, patch, read
    points: int = 10
    answer: object = None       # str, list of str, or a function taking Secrets
    hint: str = ""
    shape: str = ""             # placeholder that shows the form of the answer
    options: list = field(default_factory=list)
    check: Callable | None = None  # for check and patch: machine -> (ok, message)
    rows: list = field(default_factory=list)
    cols: list = field(default_factory=list)
    button: str = "Check my work"

    def grade(self, value, secrets, machine) -> tuple[bool, str]:
        if self.kind == "read":
            return True, ""
        if self.kind in ("check", "patch", "code"):
            if machine is None:
                return False, "Start the machine first."
            with machine.lock:
                return self.check(machine) if self.kind == "check" else self.check(machine, value)
        if self.kind == "matrix":
            if not isinstance(value, dict):
                return False, "Fill in the whole table."
            wrong = [k for k, v in self.answer.items() if value.get(k) != v]
            if any(not value.get(k) for k in self.answer):
                return False, "Fill in every box first."
            return not wrong, "" if not wrong else f"{len(wrong)} of {len(self.answer)} boxes do not match the policy."
        want = self.answer(secrets) if callable(self.answer) else self.answer
        want = [want] if isinstance(want, str) else want
        if self.kind == "choice":
            return value in want, ""
        got = norm(str(value))
        return got in [norm(w) for w in want], ""


def norm(s: str) -> str:
    s = s.strip()
    if s.upper().startswith("FLAG{"):
        return s.lower()
    return re.sub(r"\s+", " ", s.lower()).rstrip(".")


@dataclass
class Task:
    title: str
    body: str
    questions: list[Q]


@dataclass
class Room:
    id: str
    title: str
    day: str
    level: str
    minutes: int
    summary: str
    learn: list[str]
    tasks: list[Task]
    build: Callable  # (machine) -> None
    exam: bool = False  # test rooms stay hidden until a class code names them

    @property
    def questions(self):
        return [q for t in self.tasks for q in t.questions]

    @property
    def points(self):
        return sum(q.points for q in self.questions)

    def question(self, qid):
        return next((q for q in self.questions if q.id == qid), None)

    def public(self):
        """Everything the browser may see. Answers and checks stay on the server."""
        return {**self.brief(), "tasks": [{"title": t.title, "body": t.body, "questions": [
            {"id": q.id, "prompt": q.prompt, "kind": q.kind, "points": q.points, "hint": bool(q.hint), "shape": q.shape,
             "options": q.options, "rows": q.rows, "cols": q.cols, "button": q.button} for q in t.questions]} for t in self.tasks]}

    def brief(self):
        return {"id": self.id, "title": self.title, "day": self.day, "level": self.level, "minutes": self.minutes, "summary": self.summary,
                "learn": self.learn, "exam": self.exam, "points": self.points, "tasks_q": [[q.id for q in t.questions] for t in self.tasks]}
