# Alembic 迁移版本目录

此目录存放 Alembic 自动生成的迁移脚本。

## 生成新迁移

```bash
# 自动检测模型变更并生成迁移
alembic revision --autogenerate -m "描述变更内容"

# 例如：新增表
alembic revision --autogenerate -m "add api_keys table"
```

## 执行迁移

```bash
# 升级到最新版本
alembic upgrade head

# 回滚一个版本
alembic downgrade -1

# 查看当前版本
alembic current

# 查看迁移历史
alembic history --verbose
```

## 兼容性说明

项目仍保留 `database/models.py` 中的 `_migrate_*` 系列函数作为 fallback：
- 已部署的旧实例升级时，`init_db()` 会先执行 `Base.metadata.create_all()` + `_migrate_*` 自动补列
- 新部署推荐使用 `alembic upgrade head` 管理数据库版本
- 两套机制互不冲突：Alembic 的 `alembic_version` 表与 `_migrate_*` 的幂等检测独立工作
