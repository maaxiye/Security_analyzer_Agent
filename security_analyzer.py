import requests
import sys
import json
import hashlib
from zhipuai import ZhipuAI
from datetime import datetime
import os

# ========== 配置 ==========
VT_API_KEY = "692f65e08198d3eea67c732a2e3f197f82106645c10347dd6d23985f561e232f"
ZHIPU_API_KEY = "ffb9fc25f3bf4bbc9b33fa82b870b607.AjxYf3D0dQPhZEr2"
CACHE_FILE = "cache.json"  # 缓存文件，避免重复查询
# =========================

# 简单缓存
def load_cache():
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, 'r') as f:
            return json.load(f)
    return {}

def save_cache(cache):
    with open(CACHE_FILE, 'w') as f:
        json.dump(cache, f, indent=2)

def query_vt_ip(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        attrs = data["data"]["attributes"]
        stats = attrs["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        country = attrs.get("country", "未知")
        as_owner = attrs.get("as_owner", "未知")
        return (f"IP: {ip}\n国家: {country}\nAS: {as_owner}\n恶意检测: {malicious}\n可疑检测: {suspicious}\n"
                f"结论: {'恶意' if malicious > 0 else '可疑' if suspicious > 0 else '非恶意'}")
    else:
        return f"查询失败，HTTP {resp.status_code}"

def query_vt_domain(domain):
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        return (f"域名: {domain}\n恶意检测: {malicious}\n可疑检测: {suspicious}\n"
                f"结论: {'恶意' if malicious > 0 else '可疑' if suspicious > 0 else '非恶意'}")
    else:
        return f"查询失败，HTTP {resp.status_code}"

def query_vt_hash(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    resp = requests.get(url, headers=headers, timeout=10)
    if resp.status_code == 200:
        data = resp.json()
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        return (f"文件哈希: {file_hash}\n恶意检测: {malicious}\n可疑检测: {suspicious}\n"
                f"结论: {'恶意' if malicious > 0 else '可疑' if suspicious > 0 else '非恶意'}")
    else:
        return f"查询失败，HTTP {resp.status_code}"

def ai_judge(ioc_info, alert_context):
    client = ZhipuAI(api_key=ZHIPU_API_KEY)
    prompt = f"""你是一个网络安全告警研判专家。请根据以下威胁情报和告警信息进行分析。

威胁情报：
{ioc_info}

告警信息：
{alert_context}

请按照以下格式输出：
【提取的IOC】：...
【研判结论】：真实攻击 / 误报 / 可疑
【置信度】：XX%
【处置建议】：...
"""
    response = client.chat.completions.create(
        model="glm-4-flash",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.7,
    )
    return response.choices[0].message.content

def analyze_ioc(ioc, ioc_type=None):
    # 自动判断类型
    if ioc_type is None:
        if ioc.replace('.', '').isdigit():
            ioc_type = 'ip'
        elif len(ioc) == 32 or len(ioc) == 64:
            ioc_type = 'hash'
        else:
            ioc_type = 'domain'
    
    cache = load_cache()
    if ioc in cache:
        print(f"[缓存命中] {ioc}")
        return cache[ioc]
    
    if ioc_type == 'ip':
        result = query_vt_ip(ioc)
    elif ioc_type == 'hash':
        result = query_vt_hash(ioc)
    else:
        result = query_vt_domain(ioc)
    
    cache[ioc] = result
    save_cache(cache)
    return result

def main():
    if len(sys.argv) < 2:
        print("用法:")
        print("  python security_analyzer.py <IP|域名|哈希> [告警描述]")
        print("  python security_analyzer.py --batch file.txt")
        sys.exit(1)
    
    if sys.argv[1] == '--batch':
        # 批量模式：从文件读取每行一个IOC
        filename = sys.argv[2]
        with open(filename, 'r') as f:
            iocs = [line.strip() for line in f if line.strip()]
        for ioc in iocs:
            print(f"\n=== 分析 {ioc} ===")
            vt_result = analyze_ioc(ioc)
            print(vt_result)
            if len(sys.argv) > 3:
                alert = sys.argv[3]
                print("\nAI研判:")
                print(ai_judge(vt_result, alert))
            else:
                print("\n(未提供告警描述，跳过AI研判)")
        return
    
    ioc = sys.argv[1]
    alert = sys.argv[2] if len(sys.argv) > 2 else f"IOC {ioc} 触发了安全告警"
    
    print(f"正在查询 {ioc} 的威胁情报...")
    vt_result = analyze_ioc(ioc)
    print(vt_result)
    print("\n正在调用 AI 进行研判...\n")
    conclusion = ai_judge(vt_result, alert)
    print(conclusion)

if __name__ == "__main__":
    main()