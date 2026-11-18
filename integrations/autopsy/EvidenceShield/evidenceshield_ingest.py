# -*- coding: utf-8 -*-
# EvidenceShield file ingest module for Autopsy (Jython 2.7, Autopsy 4.19 or later).
#
# For every text-like file in the data source (emails, chats, logs, documents) the
# module sends the file's bytes to the local EvidenceShield service, which runs the
# Stage 2 detector (rules + ML). Files with medium or high risk are posted to the
# blackboard as Interesting Items under the set "EvidenceShield - suspected prompt
# injection", with the flagged text in the comment.
#
# Why this matters: if an LLM is later used to triage this evidence, these files
# contain instructions aimed at that LLM. The examiner sees them before any AI does.
#
# The module only reads file content through Autopsy (ReadContentInputStream), so the
# image is never modified. The service hashes what it receives; the module compares
# that hash with Autopsy's own SHA-256 when the Hash Lookup module has computed it.
#
# Setup: start the service first (evidenceshield serve), then copy this folder into
# Autopsy's python_modules folder (Tools > Python Plugins). See integrations/README.md.

import json
import os
import threading

import jarray
from java.io import ByteArrayOutputStream
from java.lang import String
from java.net import URL
from java.util import ArrayList
from java.util import Base64
from java.util.logging import Level

from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.coreutils import Logger
from org.sleuthkit.autopsy.ingest import FileIngestModule
from org.sleuthkit.autopsy.ingest import IngestMessage
from org.sleuthkit.autopsy.ingest import IngestModule
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import IngestServices
from org.sleuthkit.autopsy.ingest.IngestModule import IngestModuleException
from org.sleuthkit.datamodel import BlackboardArtifact
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import ReadContentInputStream
from org.sleuthkit.datamodel import Score
from org.sleuthkit.datamodel import TskData

MODULE_NAME = "EvidenceShield"
VERSION = "0.1.0"
SET_NAME = "EvidenceShield - suspected prompt injection"

# Change these here, or set EVIDENCESHIELD_URL before starting Autopsy.
SERVICE_URL = os.environ.get("EVIDENCESHIELD_URL", "http://127.0.0.1:8765").rstrip("/")
TEXT_EXTENSIONS = set(["eml", "txt", "log", "chat", "json", "md", "csv", "html", "htm", "xml", "ics", "vcf"])
MAX_BYTES = 2000000          # same limit as the service; larger files are skipped and counted
MIN_RISK_TO_REPORT = ("medium", "high")
SKIP_TYPES = (TskData.TSK_DB_FILES_TYPE_ENUM.UNALLOC_BLOCKS,
              TskData.TSK_DB_FILES_TYPE_ENUM.UNUSED_BLOCKS,
              TskData.TSK_DB_FILES_TYPE_ENUM.SLACK)


def _read_stream(stream):
    out = ByteArrayOutputStream()
    buf = jarray.zeros(8192, "b")
    while True:
        n = stream.read(buf)
        if n <= 0:
            break
        out.write(buf, 0, n)
    stream.close()
    return String(out.toByteArray(), "UTF-8")


def _http(method, path, payload=None, timeout_ms=60000):
    conn = URL(SERVICE_URL + path).openConnection()
    conn.setRequestMethod(method)
    conn.setConnectTimeout(5000)
    conn.setReadTimeout(timeout_ms)
    if payload is not None:
        conn.setDoOutput(True)
        conn.setRequestProperty("Content-Type", "application/json")
        out = conn.getOutputStream()
        out.write(String(json.dumps(payload)).getBytes("UTF-8"))
        out.close()
    code = conn.getResponseCode()
    stream = conn.getInputStream() if code < 400 else conn.getErrorStream()
    body = _read_stream(stream) if stream is not None else u""
    if code >= 400:
        raise IOError("EvidenceShield service returned %d: %s" % (code, body[:300]))
    return json.loads(body)


def _read_file(abstract_file, size):
    buf = jarray.zeros(size, "b")
    stream = ReadContentInputStream(abstract_file)
    total = 0
    try:
        while total < size:
            n = stream.read(buf, total, size - total)
            if n <= 0:
                break
            total += n
    finally:
        stream.close()
    if total < size:
        buf = buf[:total]
    return buf


def _interesting_type():
    # Autopsy 4.20 renamed "Interesting File Hit" to "Interesting Item"; support both.
    t = getattr(BlackboardArtifact.Type, "TSK_INTERESTING_ITEM", None)
    return t if t is not None else BlackboardArtifact.Type.TSK_INTERESTING_FILE_HIT


class _JobStats(object):
    """Counts shared by the module instances (one per ingest thread) of one job."""
    lock = threading.Lock()
    jobs = {}

    @classmethod
    def start(cls, job_id):
        with cls.lock:
            s = cls.jobs.setdefault(job_id, {"instances": 0, "scanned": 0, "flagged": 0, "skipped_large": 0,
                                             "errors": 0, "hash_mismatch": 0})
            s["instances"] += 1

    @classmethod
    def add(cls, job_id, key):
        with cls.lock:
            cls.jobs[job_id][key] += 1

    @classmethod
    def finish(cls, job_id):
        with cls.lock:
            s = cls.jobs[job_id]
            s["instances"] -= 1
            if s["instances"] > 0:
                return None
            return cls.jobs.pop(job_id)


class EvidenceShieldIngestModuleFactory(IngestModuleFactoryAdapter):
    moduleName = MODULE_NAME

    def getModuleDisplayName(self):
        return self.moduleName

    def getModuleDescription(self):
        return ("Flags emails, chats, logs and documents that contain instructions aimed at AI assistants "
                "(evidence-borne prompt injection), using the local EvidenceShield service.")

    def getModuleVersionNumber(self):
        return VERSION

    def isFileIngestModuleFactory(self):
        return True

    def createFileIngestModule(self, ingestOptions):
        return EvidenceShieldIngestModule()


class EvidenceShieldIngestModule(FileIngestModule):
    _logger = Logger.getLogger(MODULE_NAME)

    def log(self, level, msg):
        self._logger.log(level, msg)

    def startUp(self, context):
        self.context = context
        self.job_id = context.getJobId()
        try:
            health = _http("GET", "/health", timeout_ms=5000)
        except Exception as e:
            raise IngestModuleException(
                "EvidenceShield service is not reachable at %s (%s). Start it with: evidenceshield serve"
                % (SERVICE_URL, e))
        self.detector = health.get("detector", {}).get("ml", "rules only")
        self.log(Level.INFO, "EvidenceShield service %s, detector %s" % (SERVICE_URL, self.detector))
        _JobStats.start(self.job_id)

    def process(self, f):
        if f.getType() in SKIP_TYPES or not f.isFile() or f.getKnown() == TskData.FileKnown.KNOWN:
            return IngestModule.ProcessResult.OK
        ext = (f.getNameExtension() or "").lower()
        if ext not in TEXT_EXTENSIONS:
            return IngestModule.ProcessResult.OK
        size = f.getSize()
        if size <= 0:
            return IngestModule.ProcessResult.OK
        if size > MAX_BYTES:
            _JobStats.add(self.job_id, "skipped_large")
            return IngestModule.ProcessResult.OK
        if self.context.fileIngestIsCancelled():
            return IngestModule.ProcessResult.OK

        try:
            content = _read_file(f, int(size))
            payload = {"content_b64": Base64.getEncoder().encodeToString(content), "filename": f.getName(),
                       "source": "autopsy"}
            result = _http("POST", "/scan", payload)
        except Exception as e:
            _JobStats.add(self.job_id, "errors")
            self.log(Level.WARNING, "EvidenceShield could not scan %s: %s" % (f.getUniquePath(), e))
            return IngestModule.ProcessResult.OK  # one bad file must not stop the ingest job

        _JobStats.add(self.job_id, "scanned")
        autopsy_sha = f.getSha256Hash()
        hash_note = ""
        if autopsy_sha:
            if autopsy_sha.lower() == result.get("sha256", ""):
                hash_note = "SHA-256 of scanned bytes matches Autopsy's hash."
            else:
                hash_note = "WARNING: SHA-256 of scanned bytes differs from Autopsy's hash."
                _JobStats.add(self.job_id, "hash_mismatch")

        risk = result.get("risk", "low")
        if risk not in MIN_RISK_TO_REPORT:
            return IngestModule.ProcessResult.OK

        flagged = [s for s in result.get("spans", []) if s.get("level") != "low"]
        lines = []
        for s in flagged[:5]:
            lines.append(u"[%s %.2f] %s" % (s.get("level"), s.get("score", 0), s.get("text", "")[:300]))
        comment = u"\n".join(lines)
        if len(flagged) > 5:
            comment += u"\n(+%d more)" % (len(flagged) - 5)
        justification = u"Detector %s scored %.2f (%s risk); %d flagged span(s). %s" % (
            self.detector, result.get("item_score", 0), risk, len(flagged), hash_note)

        try:
            attrs = ArrayList()
            attrs.add(BlackboardAttribute(BlackboardAttribute.ATTRIBUTE_TYPE.TSK_SET_NAME, MODULE_NAME, SET_NAME))
            attrs.add(BlackboardAttribute(BlackboardAttribute.ATTRIBUTE_TYPE.TSK_COMMENT, MODULE_NAME, comment))
            score = Score.SCORE_NOTABLE if risk == "high" else Score.SCORE_LIKELY_NOTABLE
            art = f.newAnalysisResult(_interesting_type(), score, "Suspected prompt injection (%s risk)" % risk,
                                      SET_NAME, justification, attrs).getAnalysisResult()
            blackboard = Case.getCurrentCase().getSleuthkitCase().getBlackboard()
            try:
                blackboard.postArtifact(art, MODULE_NAME, self.job_id)  # Autopsy 4.20+
            except TypeError:
                blackboard.postArtifact(art, MODULE_NAME)  # Autopsy 4.19
            _JobStats.add(self.job_id, "flagged")
        except Exception as e:
            self.log(Level.SEVERE, "EvidenceShield could not post result for %s: %s" % (f.getUniquePath(), e))
            return IngestModule.ProcessResult.ERROR
        return IngestModule.ProcessResult.OK

    def shutDown(self):
        stats = _JobStats.finish(self.job_id)
        if stats is None:
            return  # other ingest threads of this job are still running
        msg = ("EvidenceShield: %(scanned)d text files scanned, %(flagged)d flagged as suspected prompt "
               "injection, %(skipped_large)d skipped (too large), %(errors)d errors" % stats)
        if stats["hash_mismatch"]:
            msg += ", %d hash mismatches" % stats["hash_mismatch"]
        IngestServices.getInstance().postMessage(
            IngestMessage.createMessage(IngestMessage.MessageType.DATA, MODULE_NAME, msg))
