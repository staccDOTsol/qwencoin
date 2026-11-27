"""Crash-safe single-instrument local command journal. No automatic deposits or credit."""
import json
import sqlite3
import threading
from dataclasses import asdict
from .risk import Contract,RiskEngine,RiskError,canonical,digest,require

class SQLiteRiskBook:
    def __init__(self, path, contract, start=0):
        self._mu=threading.RLock()
        self.db=sqlite3.connect(str(path),timeout=15,isolation_level=None,check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS risk_genesis (id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS risk_command (seq INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE,
                     payload TEXT NOT NULL, receipt TEXT NOT NULL, chain_hash TEXT NOT NULL);
        """)
        cfg={"contract":asdict(contract),"start":start}
        self.genesis=cfg
        self.contract=contract
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("INSERT OR IGNORE INTO risk_genesis VALUES (1,?)",(canonical(cfg),))
            actual=self.db.execute("SELECT config FROM risk_genesis WHERE id=1").fetchone()[0]
            require(actual==canonical(cfg),"incompatible risk genesis")
            self._reset()
            self._sync()
            self.db.execute("COMMIT")
        except BaseException:
            self.db.close();raise

    def _reset(self):
        self._engine=RiskEngine(Contract(**self.genesis["contract"]),self.genesis["start"])
        self._tail=digest(self.genesis)
    def _sync(self):
        n=len(self._engine.events)
        for seq,raw,raw_ack,link in self.db.execute(
                "SELECT seq,payload,receipt,chain_hash FROM risk_command WHERE seq>? ORDER BY seq",(n,)):
            c=json.loads(raw);ack=self._engine.apply(c)
            require(seq==n+1 and ack["seq"]==seq and canonical(ack)==raw_ack,"journal replay mismatch")
            expected=digest([self._tail,seq,raw,raw_ack])
            require(expected==link,"journal integrity failure")
            self._tail=link;n+=1
    def apply(self,c):
        with self._mu:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._sync();before=len(self._engine.events);ack=self._engine.apply(c)
                if len(self._engine.events)>before:
                    seq=ack["seq"];raw=canonical(c);raw_ack=canonical(ack)
                    new=digest([self._tail,seq,raw,raw_ack])
                    self.db.execute("INSERT INTO risk_command VALUES (?,?,?,?,?)",(seq,c["id"],raw,raw_ack,new));self._tail=new
                self.db.execute("COMMIT");return ack
            except BaseException:
                if self.db.in_transaction:self.db.execute("ROLLBACK")
                self._reset();raise
    def _read(self,name):
        with self._mu:
            # Each SELECT in _sync sees one consistent committed journal prefix.
            self._sync();return getattr(self._engine,name)()
    def accepted_after(self, seq, limit=500):
        """Trusted adapter only. Traded/account data must be redacted before publication."""
        from .risk import num
        num(seq,"cursor");num(limit,"limit",1,500)
        with self._mu:
            return [{"seq":n,"command":json.loads(cmd),"receipt":json.loads(ack)}
                    for n,cmd,ack in self.db.execute(
                      "SELECT seq,payload,receipt FROM risk_command WHERE seq>? ORDER BY seq LIMIT ?",
                      (seq,limit))]
    def accepted(self, request_id):
        """Trusted adapter only: read one accepted request for idempotent time recovery."""
        from .risk import ident
        ident(request_id,"request_id")
        with self._mu:
            row=self.db.execute("SELECT seq,payload,receipt FROM risk_command WHERE request_id=?",(request_id,)).fetchone()
            if not row:return None
            return {"seq":row[0],"command":json.loads(row[1]),"receipt":json.loads(row[2])}
    def book(self):return self._read("book")
    def snapshot(self):return self._read("snapshot")
    def state_hash(self):return self._read("state_hash")
    def journal(self):return self._read("journal")
    def close(self):
        with self._mu:self.db.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
