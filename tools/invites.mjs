// Invite codes for the relayer's account service (INVITES in tools/relayer.mjs). Needs only Node.
//   node invites.mjs FILE add COUNT [NOTE] [USES]   make COUNT codes (USES accounts each, 1 by default) and print them
//   node invites.mjs FILE list                      what is left of each code
//   node invites.mjs FILE drop NOTE                 remove the codes with this note
// The file keeps only hashes: a code is shown once, when it is made.
import { createHash, randomInt } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

const [file, cmd, ...args] = process.argv.slice(2);
const list = file && existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : [];
const save = (l) => {
   writeFileSync(`${file}.tmp`, JSON.stringify(l, null, 1), { mode: 0o600 });
   renameSync(`${file}.tmp`, file);
};
const CHARS = 'abcdefghjkmnpqrstuvwxyz23456789'; // no i, l, o, 0, 1: they are read wrong

if (file && cmd === 'add') {
   const count = Number(args[0] ?? 1), note = args[1] ?? '', uses = Number(args[2] ?? 1);
   if (!Number.isInteger(count) || count < 1 || count > 500 || !Number.isInteger(uses) || uses < 1) throw new Error('COUNT 1 to 500, USES at least 1');
   for (let i = 0; i < count; i++) {
      const code = Array.from({ length: 16 }, () => CHARS[randomInt(CHARS.length)]).join('');
      list.push({ hash: createHash('sha256').update(code).digest('hex'), uses, note });
      console.log(code.match(/.{4}/g).join('-'));
   }
   save(list);
} else if (file && cmd === 'list') {
   for (const x of list) console.log(`${x.hash.slice(0, 8)}  ${x.uses} left  ${x.note}`);
   console.log(`${list.length} codes, ${list.reduce((n, x) => n + x.uses, 0)} accounts left`);
} else if (file && cmd === 'drop' && args[0]) {
   const keep = list.filter((x) => x.note !== args[0]);
   save(keep);
   console.log(`${list.length - keep.length} codes removed`);
} else {
   console.log('node invites.mjs FILE add COUNT [NOTE] [USES] | FILE list | FILE drop NOTE');
   process.exit(1);
}
