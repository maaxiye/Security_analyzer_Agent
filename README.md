# 安全分析工具

# Security Analyzer - 威胁情报研判工具

基于 VirusTotal 和智谱 AI 的自动化安全分析脚本。输入 IP、域名或文件哈希，自动查询威胁情报并输出 AI 研判结论。

## 功能

- 支持 IP、域名、文件哈希（MD5/SHA256）分析
- 批量分析（从文件读取 IOC 列表）
- 自动缓存查询结果
- AI 生成置信度和处置建议

## 安装

1. 克隆仓库
```bash
git clone https://github.com/姝玥/security-analyzer.git
cd security-analyzer

# 安装依赖
pip install -r requirements.txt

# 配置
在 security_analyzer.py 中修改以下两个变量：

python
VT_API_KEY = "你的 VirusTotal API Key"
ZHIPU_API_KEY = "你的智谱 AI API Key"
VirusTotal API Key：注册 https://www.virustotal.com 免费获取
智谱 AI API Key：注册 https://open.bigmodel.cn 获取（glm-4-flash 免费）

# 使用
##分析单个ip
python security_analyzer.py xxx.xxx.xxx.xxx
##分析域名
python security_analyzer.py xxx.com
##分析文件哈希
python security_analyzer.py 44d88612fea8a8f36de82e1278abb02f
##批量分析
创建 iocs.txt（每行一个 IOC）：
text
45.33.32.156
evil.com
8.8.8.8
运行：
bash
python security_analyzer.py --batch iocs.txt "告警描述"