// One controller journal owns all aliases and resources within its trust domain.
// Both enrollment paths run under the caller's BEGIN IMMEDIATE transaction.
import { validateTargets } from './providers.mjs';

const stages = ['dev', 'staging', 'production'];
const alias = /^[a-z][a-z0-9-]{0,62}$/;

export function ensureBindingTable(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS deployment_binding (
    target TEXT PRIMARY KEY, spec TEXT NOT NULL,
    solution TEXT NOT NULL, stage TEXT NOT NULL, resource TEXT NOT NULL UNIQUE)`);
}

export function requireBinding(db, config, stage, spec, enroll = false) {
  const target = config.targets[stage];
  const binding = db.prepare('SELECT * FROM deployment_binding WHERE target=?').get(target);
  if (binding) {
    if (binding.solution !== config.solution || binding.stage !== stage || binding.spec !== JSON.stringify(spec))
      throw Error('Infrastructure binding changed');
  } else if (spec) {
    if (!enroll || (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deployment'").get() &&
        db.prepare('SELECT 1 FROM deployment WHERE target=?').get(target)))
      throw Error('Unbound legacy deployment target requires a fresh alias');
    const resource = [spec.provider, spec.account, spec.kind, spec.uid].join('/');
    if (db.prepare('SELECT 1 FROM deployment_binding WHERE resource=?').get(resource))
      throw Error('Infrastructure resource already bound to another alias');
    db.prepare('INSERT INTO deployment_binding(target,spec,solution,stage,resource) VALUES(?,?,?,?,?)')
      .run(target, JSON.stringify(spec), config.solution, stage, resource);
  }
}

// Reserve production too, before the first development deployment or VM command.
export function enrollTargets(db, config) {
  const targets = stages.map(stage => config.targets[stage]);
  if (new Set(targets).size !== stages.length ||
      targets.some(t => typeof t !== 'string' || !alias.test(t))) throw Error('Invalid target aliases');
  const specs = validateTargets(config.infrastructure, targets);
  for (const stage of stages) requireBinding(db, config, stage, specs[config.targets[stage]], true);
}
