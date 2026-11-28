import ExpandMoreRounded from '@mui/icons-material/ExpandMoreRounded'
import RefreshRounded from '@mui/icons-material/RefreshRounded'
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material'
import * as yaml from 'js-yaml'
import { useEffect, useMemo, useState } from 'react'

import { useProfiles } from '@/hooks/use-profiles'
import { readProfileFile } from '@/services/cmds'
import { showNotice } from '@/services/notice-service'

type PoolNode = {
  name: string
  type: string
  server: string
  port: string
}

type PoolResult = {
  uid: string
  name: string
  type: string
  nodes: PoolNode[]
  providerCount: number
  error?: string
}

const readPool = async (profile: IProfileItem): Promise<PoolResult> => {
  const uid = profile.uid
  if (!uid) throw new Error('订阅缺少标识')
  const raw = await readProfileFile(uid)
  const parsed = yaml.load(raw) as
    | {
        proxies?: Record<string, unknown>[]
        'proxy-providers'?: Record<string, unknown>
      }
    | null
    | undefined
  const nodes = Array.isArray(parsed?.proxies)
    ? parsed.proxies.map((node) => ({
        name: String(node.name ?? '未命名节点'),
        type: String(node.type ?? 'unknown'),
        server: String(node.server ?? '—'),
        port: node.port == null ? '—' : String(node.port),
      }))
    : []
  return {
    uid,
    name: profile.name || '未命名订阅',
    type: profile.type || 'unknown',
    nodes,
    providerCount: Object.keys(parsed?.['proxy-providers'] ?? {}).length,
  }
}

export const SubscriptionPools = () => {
  const { profiles, patchProfiles } = useProfiles()
  const [pools, setPools] = useState<PoolResult[]>([])
  const [loading, setLoading] = useState(false)
  const [refreshKey, setRefreshKey] = useState(0)
  const [switching, setSwitching] = useState<string | null>(null)

  const sourceProfiles = useMemo(
    () =>
      (profiles?.items ?? []).filter(
        (item) =>
          item?.uid &&
          (item.type === 'remote' || item.type === 'local'),
      ),
    [profiles?.items],
  )

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    void Promise.all(
      sourceProfiles.map(async (profile) => {
        try {
          return await readPool(profile)
        } catch (error) {
          return {
            uid: profile.uid!,
            name: profile.name || '未命名订阅',
            type: profile.type || 'unknown',
            nodes: [],
            providerCount: 0,
            error: error instanceof Error ? error.message : String(error),
          } satisfies PoolResult
        }
      }),
    )
      .then((results) => {
        if (!cancelled) setPools(results)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [sourceProfiles, refreshKey])

  const onActivate = async (uid: string) => {
    setSwitching(uid)
    try {
      const outcome = await patchProfiles({ current: uid })
      if (outcome.status === 'valid') {
        showNotice.success(
          'profiles.page.feedback.notifications.profileSwitched',
          1200,
        )
      }
    } catch (error) {
      showNotice.error(error)
    } finally {
      setSwitching(null)
    }
  }

  if (loading && pools.length === 0) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 5 }}>
        <CircularProgress size={26} />
      </Box>
    )
  }

  if (sourceProfiles.length === 0) {
    return (
      <Alert severity="info">
        暂无订阅节点池。请先到“订阅”页面添加远程订阅或本地配置。
      </Alert>
    )
  }

  return (
    <Stack spacing={1.5} sx={{ pb: 2 }}>
      <Stack direction="row" sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
        <Box>
          <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
            独立订阅节点池
          </Typography>
          <Typography variant="caption" color="text.secondary">
            每个订阅单独读取和展示节点；切换订阅后，该订阅的节点配置成为运行时配置。
          </Typography>
        </Box>
        <Button
          size="small"
          startIcon={<RefreshRounded />}
          onClick={() => setRefreshKey((value) => value + 1)}
          disabled={loading}
        >
          刷新列表
        </Button>
      </Stack>

      {pools.map((pool) => {
        const active = profiles?.current === pool.uid
        return (
          <Accordion key={pool.uid} disableGutters>
            <AccordionSummary expandIcon={<ExpandMoreRounded />}>
              <Stack
                direction="row"
                spacing={1}
                sx={{ alignItems: 'center', width: '100%', minWidth: 0, pr: 1 }}
              >
                <Box sx={{ minWidth: 0, flex: 1 }}>
                  <Typography sx={{ fontWeight: 650 }} noWrap>
                    {pool.name}
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    {pool.type === 'remote' ? '远程订阅' : '本地配置'}
                    {' · '}
                    {pool.nodes.length} 个静态节点
                    {pool.providerCount > 0
                      ? ` · ${pool.providerCount} 个代理集合`
                      : ''}
                  </Typography>
                </Box>
                {active && <Chip size="small" color="success" label="当前使用" />}
              </Stack>
            </AccordionSummary>
            <AccordionDetails>
              <Stack spacing={1}>
                {pool.error && <Alert severity="warning">{pool.error}</Alert>}
                {pool.nodes.length > 0 ? (
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>节点名称</TableCell>
                        <TableCell>协议</TableCell>
                        <TableCell>服务器</TableCell>
                        <TableCell align="right">端口</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {pool.nodes.map((node, index) => (
                        <TableRow key={`${node.name}-${index}`}>
                          <TableCell sx={{ maxWidth: 240 }}>
                            <Typography variant="body2" noWrap>
                              {node.name}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip
                              size="small"
                              variant="outlined"
                              label={node.type.toUpperCase()}
                            />
                          </TableCell>
                          <TableCell sx={{ maxWidth: 220 }}>
                            <Typography variant="body2" noWrap>
                              {node.server}
                            </Typography>
                          </TableCell>
                          <TableCell align="right">{node.port}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : (
                  !pool.error && (
                    <Typography variant="body2" color="text.secondary">
                      此配置没有直接列出的静态节点
                      {pool.providerCount > 0
                        ? '；节点来自代理集合，切换后可在运行时代理页查看。'
                        : '。'}
                    </Typography>
                  )
                )}
                <Stack direction="row" sx={{ justifyContent: 'flex-end' }}>
                  <Button
                    size="small"
                    variant={active ? 'outlined' : 'contained'}
                    disabled={active || switching !== null || Boolean(pool.error)}
                    onClick={() => onActivate(pool.uid)}
                  >
                    {switching === pool.uid
                      ? '正在切换…'
                      : active
                        ? '当前使用'
                        : '切换到此订阅'}
                  </Button>
                </Stack>
              </Stack>
            </AccordionDetails>
          </Accordion>
        )
      })}
    </Stack>
  )
}
