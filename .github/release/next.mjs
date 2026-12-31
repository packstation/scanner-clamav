// Works out the next version from the commits since the last release tag; tags and publishes nothing.
// Writes version=<x.y.z> to $GITHUB_OUTPUT; writes nothing when no release is due.
// Before 1.0.0, a breaking change leads to the next minor version. STABLE=true leads from there to 1.0.0.
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { analyzeCommits } from "@semantic-release/commit-analyzer";

const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();

const last = git("tag", "--list", "v*", "--merged", "HEAD", "--sort=-v:refname")
  .split("\n")
  .find((tag) => /^v\d+\.\d+\.\d+$/.test(tag));
const commits = git("log", "--format=%H%x1f%B%x1e", last ? `${last}..HEAD` : "HEAD")
  .split("\x1e")
  .map((entry) => entry.trim())
  .filter(Boolean)
  .map((entry) => {
    const [hash, message] = entry.split("\x1f");
    return { hash, message };
  });

// The rules of the analyzer do not know the "!" of a breaking change, as in "feat(api)!: ...".
const parserOpts = { breakingHeaderPattern: /^(\w*)(?:\((.*)\))?!: (.*)$/ };
const type = await analyzeCommits({ parserOpts }, { commits, logger: console, cwd: process.cwd() });

const next = () => {
  if (!last) return "0.1.0";
  const [major, minor, patch] = last.slice(1).split(".").map(Number);
  if (major === 0 && process.env.STABLE === "true") return "1.0.0";
  if (!type) return "";
  if (type === "patch") return `${major}.${minor}.${patch + 1}`;
  return type === "major" && major > 0 ? `${major + 1}.0.0` : `${major}.${minor + 1}.0`;
};
const version = next();
if (version) appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\n`);
