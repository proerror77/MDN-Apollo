# 按名称发现已有云资源

在可信发布机配置云 CLI 登录身份。每次明确指定云、资源类型、阿里云账号 ID 或 GCP 项目 ID、位置和完整资源名称。使用只读权限。命令不会注册环境、修改云资源或导入凭据。

```sh
node infrastructure/inventory.mjs aliyun vm "$ACCOUNT" ap-northeast-1 mdn-company
node infrastructure/inventory.mjs aliyun kubernetes "$ACCOUNT" ap-northeast-1 mdn-company
node infrastructure/inventory.mjs gcp vm "$PROJECT" us-central1-a mdn-company
node infrastructure/inventory.mjs gcp kubernetes "$PROJECT" us-central1 mdn-company
```

阿里云先用 STS GetCallerIdentity 确认账号，再执行 ECS DescribeInstances 或 ACK DescribeClustersV1。每页 20 条，超过 10 页或分页不一致会失败。GCP 使用 gcloud 列出指定项目中同名实例或集群。位置可以填 `all` 跨区查询同名资源，每项结果仍绑定具体位置。GCE 位置使用可用区，GKE 使用集群所属区域或可用区。

成功返回 JSON，包含查询范围 `scope`、匹配数 `count` 和 `resources`。每项的 `spec` 可供操作员核对后填写到部署配置的 `infrastructure` 中。另附的 `status` 为查询时状态。云账号、资源名和唯一标识属于内部信息，请妥善保存。名称匹配不能证明归属或部署授权，部署前还需核实实际目标、网络路径和运行状态。

结果为零只表示当前身份和指定范围内无精确名称匹配。命令拒绝通配符。CLI 错误、警告、响应超限或身份不匹配时以非零状态退出，不返回部分清单。该命令不涉及 Foundry 计算队列、Agent 任务编排或业务数据读取。
