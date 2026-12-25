// [NEW DRAFT] TS syntax and capability lint, additional to the strict compiler.
import ts from 'typescript';
import {readdirSync, readFileSync} from 'node:fs';
const forbidden = new Set(['eval','Function','fetch','WebSocket','XMLHttpRequest','indexedDB',
  'sessionStorage','localStorage','require','console','navigator','globalThis','browser','chrome']);
const files = readdirSync('src',{recursive:true}).filter(f=>/\.m?ts$/.test(f));
if (!files.length) throw Error('No wallet modules');
for (const name of files) {
  const source = readFileSync('src/'+name, 'utf8');
  const tree = ts.createSourceFile(name,source,ts.ScriptTarget.Latest,true);
  if (/@ts-(ignore|nocheck|expect-error)/.test(source)) throw Error('Suppression in '+name);
  function visit(node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword || node.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node) && forbidden.has(node.text)) ||
        (ts.isImportDeclaration(node) && !/^\.{1,2}\//.test(node.moduleSpecifier.text)))
      throw Error('Unexpected capability, import or any in '+name);
    ts.forEachChild(node, visit);
  }
  visit(tree);
}
console.log('[NEW DRAFT] Reviewed syntax policy for',files.length,'modules');
