# PyMonitor Tech 4.1

4.1.0 基于已部署的 PyMonitor Tech 4.0.1 升级。升级前请备份 SQLite 数据库。

## 当前包含
- Flask 管理后台与管理员登录
- HTTP / HTTPS / TCP / Ping 检测
- SQLite 检测记录与故障事件
- 每个监控项目独立 IANA 时区，新项目默认 `Asia/Shanghai`
- UTC Unix 时间戳存储，按项目时区显示
- 详情页历史检测记录、时间范围筛选和分页（每页 100 条）
- Telegram 故障/恢复通知
- 深色响应式界面、横向历史状态条
- 公开只读状态页 `/status`（无需登录，不提供管理操作）
- 自定义监控分组：创建、改名、删除、排序、项目归组
- 仪表盘分组折叠状态保存在当前浏览器
- 故障原因简化显示：HTTP 状态码或短技术标签
- Dockerfile、Gunicorn 单 Worker 运行方式

## 兼容与运行说明
1. 本项目的故障事件记录使用当前源码内的独立实现；部署前应在测试环境验证。
2. 监控项目按各自 `interval_seconds` 独立安排检测；调度器每 5 秒检查到期项目。
3. 数据库升级会新增 `groups` 表及 `monitors.group_id` 字段，不删除原监控、检测和故障记录。
4. 公开状态页只展示启用项目的名称、状态和响应时间，不展示管理操作或故障原始错误详情。
5. 分组折叠偏好保存在访问者本地浏览器。
6. 多 Worker 不支持；请保持 Gunicorn `--workers 1`。

## 本地运行
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export ADMIN_USER=admin
export ADMIN_PASSWORD='请设置强密码'
export DATA_DIR="$PWD/data"
python main.py
```
访问 `http://127.0.0.1:3000`。

默认账号来自环境变量：`ADMIN_USER` / `ADMIN_PASSWORD`。首次初始化后，密码保存在数据库哈希中；之后修改环境变量不会自动重置现有密码。

## Docker
```bash
docker build -t pymonitor-tech-4 .
docker run -d --name pymonitor4 -p 3000:3000   -e SECRET_KEY='替换为随机长密钥'   -e ADMIN_USER=admin   -e ADMIN_PASSWORD='替换为强密码'   -e CHECK_INTERVAL=60   -e TELEGRAM_BOT_TOKEN=''   -e TELEGRAM_CHAT_ID=''   -v pymonitor4-data:/app/data   --restart unless-stopped pymonitor-tech-4
```

## 环境变量
- `PORT`：监听端口，默认 3000
- `DATA_DIR`：数据目录，默认项目目录下 `data`
- `DB_PATH`：数据库完整路径，可选
- `SECRET_KEY`：Flask 会话密钥，生产必须设置
- `ADMIN_USER`：首次初始化管理员用户名，默认 admin
- `ADMIN_PASSWORD`：首次初始化管理员密码，默认 ChangeMe123!
- `CHECK_INTERVAL`：全局调度周期，默认 60 秒，最低 30 秒
- `REQUEST_TIMEOUT`：默认请求超时，默认 12 秒
- `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`：可选 Telegram 通知
- `RUN_SCHEDULER=0`：关闭内置检测线程（仅用于测试/特殊运行）

## 数据与时区
数据库记录使用 Unix UTC 时间戳；页面按监控项目的 IANA 时区转换。更改项目时区只改变显示，不应对历史时间戳加减小时。

## 监控类型
- HTTP/HTTPS：填写完整 URL
- TCP：填写 `hostname:port`
- Ping：填写主机名或 IP；容器需安装 ping 工具

## 安全
首次登录后请立即修改密码，并设置随机 `SECRET_KEY`。不要把 Telegram Token 或密码提交到 Git 仓库。


## 4.1 新功能
- Telegram 通知面板配置、加密 Token、测试发送和通知开关。
- JSON 本地备份/恢复（固定文件名、流式导出、分批导入、恢复前 SQLite 快照）。
- 六地区真实节点检测框架；需要分别部署 region_agent.py，未部署的地区不会伪造状态。

### 区域 Agent 配置
中央站点设置环境变量 `REGION_AGENT_TOKEN` 为随机长密钥。每个真实地区节点设置：
- `PYMONITOR_URL=https://你的PyMonitor域名`
- `PYMONITOR_AGENT_TOKEN=与中央站点相同的密钥`
- `PYMONITOR_REGION=sg`（日本 jp、美国 us、德国 de、法国 fr、澳大利亚 au）
- `PYMONITOR_AGENT_INTERVAL=60`（秒）

运行：`python region_agent.py`。每个地区必须运行在该地区的真实服务器上。Agent 记录的是从该地区发起 HTTP 请求到收到首个响应字节的 TTFB（包含 DNS/TCP/TLS 等连接建立过程），不是 ICMP Ping，也不是下载完整网页的总耗时。建议使用 Python 3.10+。

### 安全注意
- 设置稳定且随机的 `SECRET_KEY`；Telegram Token 使用该密钥派生 Fernet 密钥加密。不要在运行中随意更换 SECRET_KEY，否则已保存 Token 将无法解密。
- 恢复 JSON 会替换当前用户、监控、历史、事件和设置数据；恢复前会生成 `pymonitor.db.restore-safety` 数据库快照。
- JSON 备份包含加密后的 Telegram Token 配置和管理员密码哈希，请妥善保管备份文件。
