import Fastify from 'fastify';
import crypto from 'crypto';

const app = Fastify({ logger: false });

// In-memory state storage for freezes: freezeId -> { inputHash, response, candidatesRaw }
const freezes = new Map();

// Helper: Compare strings by UTF-8 byte order
function compareUtf8Bytes(a, b) {
  return Buffer.from(String(a), 'utf8').compare(Buffer.from(String(b), 'utf8'));
}

// Compute SHA-256 hex string over UTF-8 string
function sha256Utf8(str) {
  return crypto.createHash('sha256').update(Buffer.from(str, 'utf8')).digest('hex');
}

// Format inventory item compact JSON with exact key order: name, bytes, sha256
function serializeInventoryItem(item) {
  return JSON.stringify({
    name: item.name,
    bytes: item.bytes,
    sha256: item.sha256
  });
}

app.post('/quantize', async (request, reply) => {
  const body = request.body;
  if (!body || typeof body !== 'object' || typeof body.phase !== 'string') {
    return reply.status(400).send({ error: 'INVALID_INPUT' });
  }

  // ==========================================
  // PHASE: FREEZE
  // ==========================================
  if (body.phase === 'freeze') {
    const { freezeId, calibrationDigest, tokenizerDigest, allowedUnsupportedReasons, candidates } = body;

    // Reject missing / invalid root fields without reserving freezeId
    if (
      typeof freezeId !== 'string' ||
      freezeId.length === 0 ||
      freezeId.length > 128 ||
      typeof calibrationDigest !== 'string' ||
      calibrationDigest.length === 0 ||
      typeof tokenizerDigest !== 'string' ||
      tokenizerDigest.length === 0 ||
      !Array.isArray(allowedUnsupportedReasons) ||
      !Array.isArray(candidates) ||
      candidates.length === 0
    ) {
      return reply.status(400).send({ error: 'INVALID_INPUT' });
    }

    // Check for replay / freezeId conflict
    const currentInputHash = sha256Utf8(JSON.stringify(body));
    if (freezes.has(freezeId)) {
      const stored = freezes.get(freezeId);
      if (stored.inputHash === currentInputHash) {
        return reply.status(200).send(stored.response);
      }
      return reply.status(409).send({ error: 'FREEZE_ID_CONFLICT' });
    }

    // Validate unique allowed reasons
    const allowedReasonsSet = new Set();
    for (const r of allowedUnsupportedReasons) {
      if (typeof r !== 'string' || r.length === 0 || allowedReasonsSet.has(r)) {
        return reply.status(400).send({ error: 'INVALID_INPUT' });
      }
      allowedReasonsSet.add(r);
    }

    // Validate candidate names uniqueness
    const candidateNames = new Set();
    for (const c of candidates) {
      if (!c || typeof c !== 'object' || typeof c.name !== 'string' || c.name.length === 0 || candidateNames.has(c.name)) {
        return reply.status(400).send({ error: 'INVALID_INPUT' });
      }
      candidateNames.add(c.name);
    }

    const processedCandidates = [];

    for (const cand of candidates) {
      const { name, files, loadable, calibrationDigest: cCalib, tokenizerDigest: cTok, unsupportedReason } = cand;
      const reasonCodes = new Set();

      let isFilesValid = files && typeof files === 'object' && !Array.isArray(files) && Object.keys(files).length > 0;
      let inventory = [];
      let totalBytes = null;
      let packageDigest = null;

      if (isFilesValid) {
        let total = 0;
        const fileNames = Object.keys(files);
        for (const fName of fileNames) {
          const fContent = files[fName];
          if (typeof fName !== 'string' || fName.length === 0 || typeof fContent !== 'string') {
            isFilesValid = false;
            break;
          }
          const buf = Buffer.from(fContent, 'utf8');
          const fileBytes = buf.length;
          const fileSha = crypto.createHash('sha256').update(buf).digest('hex');
          total += fileBytes;
          inventory.push({ name: fName, bytes: fileBytes, sha256: fileSha });
        }

        if (isFilesValid) {
          inventory.sort((a, b) => compareUtf8Bytes(a.name, b.name));
          totalBytes = total;
          const serializedInventory = '[' + inventory.map(serializeInventoryItem).join(',') + ']';
          packageDigest = sha256Utf8(serializedInventory);
        }
      }

      if (!isFilesValid) {
        inventory = [];
        totalBytes = null;
        packageDigest = null;
        reasonCodes.add('INVALID_INPUT');
      }

      let status = 'frozen';

      if (typeof unsupportedReason === 'string' && unsupportedReason.length > 0) {
        if (!allowedReasonsSet.has(unsupportedReason)) {
          reasonCodes.add('UNALLOWED_UNSUPPORTED_REASON');
        } else {
          status = 'unsupported';
        }
      } else {
        if (typeof loadable !== 'boolean' || !loadable) {
          reasonCodes.add('NOT_LOADABLE');
        }
        if (typeof cCalib !== 'string' || cCalib !== calibrationDigest) {
          reasonCodes.add('CALIBRATION_MISMATCH');
        }
        if (typeof cTok !== 'string' || cTok !== tokenizerDigest) {
          reasonCodes.add('TOKENIZER_MISMATCH');
        }
      }

      if (reasonCodes.size > 0) {
        status = 'invalid';
      }

      processedCandidates.push({
        name,
        status,
        inventory,
        totalBytes,
        packageDigest,
        reasonCodes: Array.from(reasonCodes).sort(compareUtf8Bytes)
      });
    }

    processedCandidates.sort((a, b) => compareUtf8Bytes(a.name, b.name));

    const response = {
      freezeId,
      candidates: processedCandidates
    };

    freezes.set(freezeId, {
      inputHash: currentInputHash,
      response,
      candidates: processedCandidates
    });

    return reply.status(200).send(response);
  }

  // ==========================================
  // PHASE: SELECT
  // ==========================================
  if (body.phase === 'select') {
    const { freezeId, candidates, policy, latencies, rows } = body;

    if (
      !body ||
      typeof freezeId !== 'string' ||
      !Array.isArray(candidates) ||
      !policy ||
      typeof policy !== 'object' ||
      Array.isArray(policy) ||
      !Array.isArray(rows)
    ) {
      return reply.status(400).send({ error: 'INVALID_INPUT' });
    }

    const { maxBytes, aggregateFloor, requiredSlices, maxLatencyMs, candidateOrder } = policy;

    let isPolicyValid = true;
    if (
      typeof maxBytes !== 'number' || !Number.isSafeInteger(maxBytes) || maxBytes < 0 ||
      typeof aggregateFloor !== 'number' || !Number.isFinite(aggregateFloor) || aggregateFloor < 0 || aggregateFloor > 1 ||
      typeof maxLatencyMs !== 'number' || !Number.isFinite(maxLatencyMs) || maxLatencyMs < 0 ||
      !Array.isArray(candidateOrder) || candidateOrder.length === 0 ||
      !requiredSlices || typeof requiredSlices !== 'object' || Array.isArray(requiredSlices)
    ) {
      isPolicyValid = false;
    }

    const candidateOrderSet = new Set(Array.isArray(candidateOrder) ? candidateOrder : []);
    if (Array.isArray(candidateOrder) && candidateOrderSet.size !== candidateOrder.length) {
      isPolicyValid = false;
    }

    if (isPolicyValid) {
      for (const [sName, sFloor] of Object.entries(requiredSlices)) {
        if (typeof sName !== 'string' || typeof sFloor !== 'number' || !Number.isFinite(sFloor) || sFloor < 0 || sFloor > 1) {
          isPolicyValid = false;
          break;
        }
      }
    }

    // Verify candidate set matches candidateOrder
    const suppliedCandidateNames = new Set(candidates.map(c => c?.name));
    if (suppliedCandidateNames.size !== candidates.length) {
      isPolicyValid = false;
    } else {
      if (candidateOrderSet.size !== suppliedCandidateNames.size || !candidateOrder.every(n => suppliedCandidateNames.has(n))) {
        isPolicyValid = false;
      }
    }

    // Lineage check against frozen state
    let lineageValid = false;
    let storedFreeze = null;
    if (freezes.has(freezeId)) {
      storedFreeze = freezes.get(freezeId);
      if (JSON.stringify(candidates) === JSON.stringify(storedFreeze.response.candidates)) {
        lineageValid = true;
      }
    }

    const results = [];
    const admittedCandidates = [];

    // Order of evaluation follows candidateOrder, fallback to UTF-8 name
    const orderedCandidateNames = isPolicyValid && Array.isArray(candidateOrder)
      ? [...candidateOrder]
      : candidates.map(c => c?.name || '').sort(compareUtf8Bytes);

    for (const candName of orderedCandidateNames) {
      const cand = candidates.find(c => c?.name === candName);
      const reasonCodes = new Set();

      if (!isPolicyValid) {
        reasonCodes.add('INVALID_POLICY');
      }

      if (!lineageValid) {
        reasonCodes.add('INVALID_LINEAGE');
      }

      if (!cand || cand.status !== 'frozen') {
        reasonCodes.add('NOT_FROZEN');
      }

      // Recompute inventory manifest integrity
      let manifestValid = true;
      let recomputedTotalBytes = 0;
      if (cand && Array.isArray(cand.inventory) && cand.inventory.length > 0) {
        const sortedInv = [...cand.inventory].sort((a, b) => compareUtf8Bytes(a.name, b.name));
        for (const item of sortedInv) {
          if (!item || typeof item.bytes !== 'number' || typeof item.sha256 !== 'string') {
            manifestValid = false;
            break;
          }
          recomputedTotalBytes += item.bytes;
        }
        const serialized = '[' + sortedInv.map(serializeInventoryItem).join(',') + ']';
        const expectedPkgDigest = sha256Utf8(serialized);
        if (expectedPkgDigest !== cand.packageDigest || recomputedTotalBytes !== cand.totalBytes) {
          manifestValid = false;
        }
      } else {
        manifestValid = false;
      }

      if (!manifestValid) {
        reasonCodes.add('INVALID_MANIFEST');
      }

      // Validate latency
      let latencyMs = null;
      let latencyValid = false;
      if (latencies && typeof latencies === 'object' && !Array.isArray(latencies) && typeof latencies[candName] === 'number') {
        const lat = latencies[candName];
        if (Number.isFinite(lat) && lat >= 0) {
          latencyMs = lat;
          latencyValid = true;
          if (isPolicyValid && latencyMs > maxLatencyMs) {
            reasonCodes.add('LATENCY_LIMIT');
          }
        }
      }
      if (!latencyValid) {
        reasonCodes.add('INVALID_INPUT');
      }

      // Check size limit
      let validatedTotalBytes = manifestValid ? recomputedTotalBytes : null;
      if (manifestValid && isPolicyValid && validatedTotalBytes > maxBytes) {
        reasonCodes.add('SIZE_LIMIT');
      }

      // Validate predictions and compute metrics
      let predictionsValid = Array.isArray(rows) && rows.length > 0;
      let totalCorrect = 0;
      const sliceCounts = new Map();

      if (predictionsValid) {
        for (const r of rows) {
          if (
            !r ||
            typeof r !== 'object' ||
            (r.label !== 0 && r.label !== 1) ||
            typeof r.slice !== 'string' ||
            r.slice.length === 0 ||
            !r.predictions ||
            typeof r.predictions !== 'object' ||
            (r.predictions[candName] !== 0 && r.predictions[candName] !== 1)
          ) {
            predictionsValid = false;
            break;
          }
          const pred = r.predictions[candName];
          const isCorrect = pred === r.label ? 1 : 0;
          totalCorrect += isCorrect;

          if (!sliceCounts.has(r.slice)) {
            sliceCounts.set(r.slice, { correct: 0, total: 0 });
          }
          const s = sliceCounts.get(r.slice);
          s.correct += isCorrect;
          s.total += 1;
        }
      }

      let aggregate = null;
      let slicesMap = null;

      if (!predictionsValid) {
        reasonCodes.add('INVALID_PREDICTIONS');
      } else {
        aggregate = parseFloat((totalCorrect / rows.length).toFixed(12));
        slicesMap = {};

        if (isPolicyValid && aggregate < aggregateFloor) {
          reasonCodes.add('AGGREGATE_FLOOR');
        }

        if (isPolicyValid && requiredSlices) {
          for (const [sName, sFloor] of Object.entries(requiredSlices)) {
            if (!sliceCounts.has(sName)) {
              reasonCodes.add(`MISSING_SLICE:${sName}`);
            } else {
              const s = sliceCounts.get(sName);
              const sliceAcc = parseFloat((s.correct / s.total).toFixed(12));
              slicesMap[sName] = sliceAcc;
              if (sliceAcc < sFloor) {
                reasonCodes.add(`SLICE_FLOOR:${sName}`);
              }
            }
          }
        }
      }

      const admitted = reasonCodes.size === 0;

      const resultObj = {
        name: candName,
        aggregate,
        slices: slicesMap,
        totalBytes: validatedTotalBytes,
        latencyMs,
        admitted,
        reasonCodes: Array.from(reasonCodes).sort(compareUtf8Bytes)
      };

      results.push(resultObj);

      if (admitted) {
        admittedCandidates.push({
          name: candName,
          totalBytes: validatedTotalBytes,
          latencyMs,
          orderIndex: Array.isArray(candidateOrder) ? candidateOrder.indexOf(candName) : 0,
          candObj: cand
        });
      }
    }

    // Select winner: smaller bytes, lower latency, then candidateOrder priority
    let selected = null;
    let packageManifest = null;

    if (admittedCandidates.length > 0) {
      admittedCandidates.sort((a, b) => {
        if (a.totalBytes !== b.totalBytes) return a.totalBytes - b.totalBytes;
        if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
        return a.orderIndex - b.orderIndex;
      });

      const winner = admittedCandidates[0];
      selected = winner.name;
      packageManifest = winner.candObj;
    }

    return reply.status(200).send({
      freezeId,
      selected,
      results,
      packageManifest
    });
  }

  return reply.status(400).send({ error: 'INVALID_INPUT' });
});

const start = async () => {
  try {
    const port = process.env.PORT || 3000;
    await app.listen({ port, host: '0.0.0.0' });
    console.log(`Server listening on port ${port}`);
  } catch (err) {
    console.error(err);
    process.exit(1);
  }
};

start();