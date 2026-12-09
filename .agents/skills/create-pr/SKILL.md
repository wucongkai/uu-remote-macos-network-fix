---
name: create-pr
description: 按团队规范提交 Pull Request:提交前门禁检查、规范的 PR 描述、提交后处理 review 意见。用户要求提 PR / 交 PR 时使用。
---

# 提交 PR

完整流程分三个阶段,**三个阶段都完成才算任务结束**——尤其不要建完 PR 就停。

## 阶段一:提交前门禁

按顺序检查,任何一条不过就先解决:

1. **有对应 Issue 吗?** 没有则先走 `create-issue` skill 补建,PR 必须 `Closes #xxx`。
2. **体量检查**:`git diff <目标分支> --stat` 排除测试文件后,对照 `docs/engineering.md` 第 16.4 节的体量红线(约 1000 行);超线则停下来向用户提出拆分方案,不要直接提交。
3. **依赖与同步卫生**:
   - 若修改了 `apps/api/go.mod` / `go.sum`,确认没有引入未经确认的第三方依赖且 `cd apps/api && go mod tidy` 无残留改动。
   - 若修改了 `apps/web/package.json`,确认 `apps/web/package-lock.json` 已同步更新。
   - 若修改了 `.claude/skills/` 或 `.agents/skills/`,运行 `diff -rq .claude/skills .agents/skills` 确认两目录完全一致。
4. **对抗性自查**:先走 `self-review` skill 做独立审查,处理完发现的问题再继续。
5. **开发者自测**:根据 Issue PRD、验收标准(AC)和实际 diff 设计场景化自测案例并执行。当前开发 Agent(如 Claude / Codex 等)能本地执行的场景由 Agent 编写并执行;Agent 无法操作的真机、线上账号或外部环境场景必须明确交给开发者补测;不能只生成案例而不执行。保留每条案例的执行者和实际结果用于 PR 正文。
6. **本地跑对应工程门禁**(基于相对目标分支的完整 PR diff 按影响范围选择):
   - **纯文档 / 注释 / 流程说明改动**(不影响运行时代码、构建或测试):执行文档走读、路径与链接检查;涉及 `openspec/` 变更时运行 `openspec validate --all --strict`。
   - **Go 后端(`apps/api/`)改动**:
     - 格式检查:`cd apps/api && test -z "$(gofmt -l .)"`
     - 静态检查:`cd apps/api && go vet ./...`
     - 单元测试与 API 流程测试:默认推荐运行全量 `cd apps/api && go test ./...`(FeedCore 默认测试使用内存替身,不依赖外部中间件,执行很快);如确为单模块局部改动,至少运行受影响模块、调用方测试及新增回归测试,涉及 `internal/infra/`、`router/`、`migration/`、公共中间件或无法明确界定影响范围时**必须全量运行**。
     - 真实 MySQL 并发/存储引擎集成测试:若改动涉及 MySQL 事务/锁(如 `internal/infra/persistence/interaction/`)且本地具备测试 MySQL,补跑 `cd apps/api && FEEDCORE_TEST_MYSQL_DSN='...' go test ./internal/infra/persistence/interaction/`;若无本地 MySQL 环境,必须在 PR 正文中注明未执行原因与风险。
   - **Web 前端(`apps/web/`)改动**:`npm --prefix apps/web run build`
   - **容器与监控配置(`apps/docker-compose.yml`、`apps/monitoring/`)改动**:`cd apps && docker compose config`
   - **OpenSpec 规格(`openspec/`)改动**:`openspec validate --all --strict`
   - 保留选测依据、实际命令和输出摘要用于 PR 正文;本次范围要求的必跑门禁失败或未执行时,不要创建 PR。
7. **diff 卫生**:确认没有调试打印、没有顺手改的无关文件、没有 `ISSUE_DRAFT` / `PR_DRAFT` 等草稿文件混入提交,且按 `docs/engineering.md` 第 15 节同步了必要文档。

## 阶段二:创建 PR

- **标题**:Conventional Commits 格式 `type(scope): 简短描述`(如 `fix(interaction): 避免高并发点赞触发 InnoDB 间隙锁死锁`)。
- **正文**:中文直白三段,写给无法深入代码细节的人类审阅者:
  1. **解决了什么**——一两句,对应 Issue 的问题。
  2. **怎么解决的**——思路层面(为什么选这个方案、权衡了什么),不逐文件罗列实现细节。
  3. **自测案例与测试情况**——必须分成两部分,不能只贴 `go test` / `npm run build` 汇总来代替开发者自测:
     - **开发者自测案例**:依据 Issue PRD 与验收标准(AC)设计,逐项写明对应的需求或 AC 编号、场景、前置条件、操作步骤或验证方式、预期结果、实际结果和执行者(如 `Agent` / `Codex` / `开发者`)。案例可以通过手工操作、curl/接口验证或定向自动化测试执行;至少覆盖核心正常流程以及相关边界/异常场景(无适用边界场景时说明理由,不得虚构)。推荐使用「对应 PRD / 验收标准 | 场景 | 前置条件 | 操作步骤或验证方式 | 预期结果 | 实际结果 | 执行者」表格。
     - **工程测试结果**:单独列出 `gofmt`、`go vet`、`go test`、`npm run build`、`docker compose config`、`openspec validate` 等实际执行的命令及输出摘要(通过数、失败数、耗时或关键输出),注明 `go test` 策略(全量 / 定向 / 跳过)、改动范围和选测依据;若有远端 CI,与本地结果分开记录,尚未完成时注明待 CI 验证。必跑门禁不得标为“未执行”;可选测试(如 `FEEDCORE_TEST_MYSQL_DSN` 真库压测/并发测试)未执行时须说明原因及风险。
- 标注涉及模块:【模块】标签(`docs/engineering.md` 第 16.1 节)。
- GitHub label 使用 `docs/engineering.md` 第 16.1 节 `GitHub label` 列的英文名(`user`、`content`、`interaction`、`feed`、`experience`、`governance`、`web`、`infra`),通过 `gh pr create --label` 添加;不要把中文【模块】标签直接传给 `--label`。
- `Closes #xxx` 关联 Issue。
- 关键文件可用「改动 | 说明」表格,**只列关键的几个**,不全量罗列。
- 用 `gh pr create --label "<module>"` 直接创建;涉及多个模块时重复传 `--label`,例如 `--label "interaction" --label "infra"`。超过 3 个模块时先按 `docs/engineering.md` 第 16.1 节判断是否应拆分 PR。

## 阶段三:等待并处理 review

1. **检查仓库是否配置了自动 review 机器人**(如 `.github/workflows/` 中存在 PR-Agent 等自动评审工作流,或近期 PR 有机器人评论):
   - **若未配置自动 review 机器人**:直接向用户汇总 PR 链接、自查与门禁结果,不空等轮询。
   - **若已配置自动 review 机器人**:PR 创建后轮询 `gh pr view <编号> --comments`,间隔 2-3 分钟,最多等约 10 分钟;超时仍无机器人评论,向用户说明后结束,不无限等待。
2. 对收到的每条 review 意见逐条处理,不允许无视任何一条:
   - **意见成立** → 修改代码、重跑受影响门禁并 push(若触发新一轮自动 review,重复本阶段,**最多 2 轮**;之后仍有新意见,汇总交用户决策)。
   - **意见不成立** → 在 PR 里回复,有理有据地说明理由;同一条意见只回复一次,不与机器人多轮辩论。
3. **已解决的意见要闭环**:每轮 push 后,随即在本轮已修复的每条意见 comment 下回复已解决并注明修复 commit。若该意见是 inline review 线程,回复后再置为 resolved(用 `gh api graphql` 查 `pullRequest.reviewThreads` 拿线程 id,调 `resolveReviewThread` mutation);整条 comment 型意见回复即算闭环。
4. 向用户汇总:PR 链接、review 意见列表(或“仓库未配置自动 review 机器人”)、每条的处理结果(已修改并 resolved / 已回复理由)。

## 备注

- 合并方式优先 Squash and merge(由人操作,不要自行合并)。
