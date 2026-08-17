import { NextResponse, type NextRequest } from "next/server";
import {
  clearAuthCookies,
  getMissingAuthEnv,
  setAuthCookies,
  type AuthRole,
  verifyPassword,
} from "@/lib/server/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const parseLoginPayload = (payload: unknown): { role: AuthRole; password: string } | null => {
  if (!isRecord(payload) || typeof payload.password !== "string") return null;
  return {
    role: payload.mode === "admin" ? "admin" : "site",
    password: payload.password,
  };
};

const parseLogoutPayload = (payload: unknown): AuthRole | "all" => {
  if (!isRecord(payload)) return "all";
  if (payload.mode === "site" || payload.mode === "admin") return payload.mode;
  return "all";
};

export async function POST(request: NextRequest) {
  console.log("=====登录接口开始执行=====");
  try {
    const rawData = await request.json().catch(() => null);
    console.log("前端提交原始数据：", rawData);

    const payload = parseLoginPayload(rawData);
    console.log("解析后登录数据：", payload);

    if (!payload) {
      console.log("请求体格式错误，返回400");
      return NextResponse.json({ error: "Invalid login payload" }, { status: 400 });
    }

    // 强制打印，放在调用函数前
    console.log("即将检测环境变量");
    const missingEnv = getMissingAuthEnv(true);
    console.log("【调试】缺失的登录环境变量列表：", missingEnv);

    if (missingEnv.length > 0) {
      console.log("环境变量缺失，返回503");
      return NextResponse.json({ error: "Authentication is not configured" }, { status: 503 });
    }

    const passOk = verifyPassword(payload.role, payload.password);
    console.log("密码校验结果：", passOk);
    if (!passOk) {
      return NextResponse.json({ error: "Invalid password" }, { status: 401 });
    }

    const response = NextResponse.json({ ok: true, role: payload.role });
    setAuthCookies(response, payload.role);
    console.log("登录校验通过，返回成功");
    return response;
  } catch (err) {
    console.error("【登录接口致命报错详情】", err);
    return NextResponse.json({ error: "服务异常" }, { status: 503 });
  }
}

export async function DELETE(request: NextRequest) {
  try {
    const payload = await request.json().catch(() => null);
    console.log("登出请求数据：", payload);
    const role = parseLogoutPayload(payload);
    const response = NextResponse.json({ ok: true });
    clearAuthCookies(response, role);
    return response;
  } catch (err) {
    console.error("【登出接口报错】", err);
    return NextResponse.json({ error: "登出失败" }, { status: 500 });
  }
}