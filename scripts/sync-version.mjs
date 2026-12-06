// npm "version" hook: copy package.json's new version into src/index.ts VERSION
import { readFileSync, writeFileSync } from 'node:fs'
const f = 'src/index.ts', v = process.env.npm_package_version
writeFileSync(f, readFileSync(f, 'utf8').replace(/VERSION = '[^']*'/, `VERSION = '${v}'`))
