use rustc_abi::{Align, Size};
use rustc_ast::Mutability;
use rustc_middle::mir::interpret::{AllocInit, InterpResult, PointerArithmetic, interp_ok};

use crate::*;

impl<'tcx> EvalContextExt<'tcx> for MiriInterpCx<'tcx> {}
#[allow(non_snake_case)]
pub trait EvalContextExt<'tcx>: MiriInterpCxExt<'tcx> {
    declare_shim! {
        name: HeapAlloc,
        sig: extern "system" fn(winapi::HANDLE, u32, usize) -> *_,
    }
    fn HeapAlloc(
        &mut self,
        [handle, flags, size]: [&OpTy<'tcx>; 3],
        dest: &MPlaceTy<'tcx>,
    ) -> InterpResult<'tcx> {
        let ecx = self.eval_context_mut();

        ecx.read_target_isize(handle)?;
        let flags = ecx.read_scalar(flags)?.to_u32()?;
        let size = ecx.read_target_usize(size)?;
        const HEAP_ZERO_MEMORY: u32 = 0x00000008;
        let init = if (flags & HEAP_ZERO_MEMORY) == HEAP_ZERO_MEMORY {
            AllocInit::Zero
        } else {
            AllocInit::Uninit
        };
        // Alignment is twice the pointer size.
        // Source: <https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapalloc>
        let align = ecx.tcx.pointer_size().bytes().strict_mul(2);
        let ptr = ecx.allocate_ptr(
            Size::from_bytes(size),
            Align::from_bytes(align).unwrap(),
            MiriMemoryKind::WinHeap.into(),
            init,
            Mutability::Mut,
        )?;
        ecx.write_pointer(ptr, dest)?;
        interp_ok(())
    }

    declare_shim! {
        name: HeapFree,
        sig: extern "system" fn(winapi::HANDLE, u32, *_) -> winapi::BOOL,
    }
    fn HeapFree(
        &mut self,
        [handle, flags, ptr]: [&OpTy<'tcx>; 3],
        dest: &MPlaceTy<'tcx>,
    ) -> InterpResult<'tcx> {
        let ecx = self.eval_context_mut();
        ecx.read_target_isize(handle)?;
        ecx.read_scalar(flags)?.to_u32()?;
        let ptr = ecx.read_pointer(ptr)?;
        // "This pointer can be NULL." It doesn't say what happens then, but presumably nothing.
        // (https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapfree)
        if !ecx.ptr_is_null(ptr)? {
            ecx.deallocate_ptr(ptr, None, MiriMemoryKind::WinHeap.into())?;
        }
        ecx.write_scalar(Scalar::from_i32(1), dest)?;
        interp_ok(())
    }

    declare_shim! {
        name: HeapReAlloc,
        sig: extern "system" fn(winapi::HANDLE, u32, *_, usize) -> *_,
    }
    fn HeapReAlloc(
        &mut self,
        [handle, flags, old_ptr, size]: [&OpTy<'tcx>; 4],
        dest: &MPlaceTy<'tcx>,
    ) -> InterpResult<'tcx> {
        let ecx = self.eval_context_mut();
        ecx.read_target_isize(handle)?;
        ecx.read_scalar(flags)?.to_u32()?;
        let old_ptr = ecx.read_pointer(old_ptr)?;
        let size = ecx.read_target_usize(size)?;
        let align = ecx.tcx.pointer_size().bytes().strict_mul(2); // same as above
        // The docs say that `old_ptr` must come from an earlier HeapAlloc or HeapReAlloc,
        // so unlike C `realloc` we do *not* allow a NULL here.
        // (https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heaprealloc)
        let new_ptr = ecx.reallocate_ptr(
            old_ptr,
            None,
            Size::from_bytes(size),
            Align::from_bytes(align).unwrap(),
            MiriMemoryKind::WinHeap.into(),
            AllocInit::Uninit,
        )?;
        ecx.write_pointer(new_ptr, dest)?;
        interp_ok(())
    }

    declare_shim! {
        name: LocalFree,
        sig: extern "system" fn(winapi::HLOCAL) -> winapi::HLOCAL,
    }
    fn LocalFree(&mut self, [ptr]: [&OpTy<'tcx>; 1], dest: &MPlaceTy<'tcx>) -> InterpResult<'tcx> {
        let ecx = self.eval_context_mut();
        let ptr = ecx.read_pointer(ptr)?;
        // "If the hMem parameter is NULL, LocalFree ignores the parameter and returns NULL."
        // (https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-localfree)
        if !ecx.ptr_is_null(ptr)? {
            ecx.deallocate_ptr(ptr, None, MiriMemoryKind::WinLocal.into())?;
        }
        ecx.write_int(0, dest)?;
        interp_ok(())
    }
}
