//! Public C2SP Merkle hash tiles. No receipt entry bundles are served.

use axum::{
    extract::{OriginalUri, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Response},
};

use super::CoreState;
use crate::error::AppError;

const TILE_WIDTH: u16 = 256;
const TILE_HEIGHT: u8 = 8;

#[derive(Debug, PartialEq, Eq)]
struct Tile {
    level: u8,
    index: u64,
    width: u16,
}

fn decimal(segment: &str) -> Option<u8> {
    if segment.len() > 1 && segment.starts_with('0') || !segment.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    segment.parse().ok()
}

impl Tile {
    fn parse(path: &str) -> Option<Self> {
        let (level, coordinates) = path.strip_prefix("/tile/")?.split_once('/')?;
        let level = decimal(level)?;
        if level > 63 {
            return None;
        }
        let (coordinates, width) = match coordinates.split_once(".p/") {
            Some((coordinates, width)) => {
                let width = decimal(width)?;
                if width == 0 {
                    return None;
                }
                (coordinates, u16::from(width))
            }
            None => (coordinates, TILE_WIDTH),
        };

        let mut groups = coordinates.split('/').peekable();
        let mut index = 0u64;
        while let Some(group) = groups.next() {
            let has_more = groups.peek().is_some();
            let digits = if has_more {
                group.strip_prefix('x')?
            } else {
                group
            };
            if digits.len() != 3
                || !digits.bytes().all(|b| b.is_ascii_digit())
                || (has_more && index == 0 && digits == "000")
            {
                return None;
            }
            index = index
                .checked_mul(1000)?
                .checked_add(digits.parse::<u64>().ok()?)?;
        }
        Some(Self {
            level,
            index,
            width,
        })
    }

    /// Map tile coordinates to the first binary node and the interval of
    /// checkpoint sizes whose right edge calls for this width.
    fn range(&self) -> Option<(u8, u64, u64, u64)> {
        let height = self.level.checked_mul(TILE_HEIGHT)?;
        let span = 1u64.checked_shl(u32::from(height))?;
        let first = self.index.checked_mul(u64::from(TILE_WIDTH))?;
        let min = first
            .checked_add(u64::from(self.width))?
            .checked_mul(span)?;
        let max = i64::MAX as u64;
        if min > max {
            return None;
        }
        Some((height, first, min, min.saturating_add(span - 1).min(max)))
    }
}

/// A C2SP Merkle hash tile, containing between 1 and 256 consecutive
/// SHA-256 hashes. Receipt entry bundles are not published.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/tile/{tile_path}",
    params(
        ("tile_path" = String, Path, description = "C2SP height-8 tile coordinates: <level>/<index> or <level>/<index>.p/<width>; index can span multiple slash-separated path segments")
    ),
    responses(
        (status = 200, description = "Concatenated 32-byte Merkle hashes", body = String, content_type = "application/octet-stream"),
        (status = 404, description = "Tile does not exist at a published checkpoint or path is invalid"),
        (status = 429, description = "Rate limited")
    )
))]
pub(super) async fn get_tile_handler(
    OriginalUri(uri): OriginalUri,
    State(state): State<CoreState>,
) -> Response {
    match read_tile(&state, uri.path()).await {
        Ok(Some(bytes)) => (
            [
                (CONTENT_TYPE, "application/octet-stream"),
                (CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            bytes,
        )
            .into_response(),
        // A tile that isn't available today may be published later.
        Ok(None) => ([(CACHE_CONTROL, "no-store")], StatusCode::NOT_FOUND).into_response(),
        Err(error) => ([(CACHE_CONTROL, "no-store")], error).into_response(),
    }
}

async fn read_tile(state: &CoreState, path: &str) -> Result<Option<Vec<u8>>, AppError> {
    let Some(tile) = Tile::parse(path) else {
        return Ok(None);
    };
    let Some((height, first, min_size, max_size)) = tile.range() else {
        return Ok(None);
    };
    let network_id = &state.config.id;
    let available = if tile.width == TILE_WIDTH {
        state
            .storage
            .get_latest_checkpoint(network_id)
            .await?
            .is_some_and(|checkpoint| checkpoint.tree_size >= min_size)
    } else {
        state
            .storage
            .has_checkpoint_in_range(network_id, min_size, max_size)
            .await?
    };
    if !available {
        return Ok(None);
    }
    let nodes = state
        .storage
        .log_node_range(network_id, height, first, tile.width)
        .await?;
    Ok(Some(nodes.into_iter().flatten().collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_c2sp_coordinates_and_computes_published_size_intervals() {
        let tile = Tile::parse("/tile/1/x001/x234/067.p/17").unwrap();
        assert_eq!(
            tile,
            Tile {
                level: 1,
                index: 1_234_067,
                width: 17,
            }
        );
        let first = 1_234_067 * 256;
        let min = (first + 17) * 256;
        assert_eq!(tile.range(), Some((8, first, min, min + 255)));
        assert_eq!(
            Tile::parse("/tile/0/000").unwrap().range(),
            Some((0, 0, 256, 256))
        );
        assert_eq!(
            Tile::parse("/tile/0/001.p/255").unwrap().range(),
            Some((0, 256, 511, 511))
        );
        assert_eq!(Tile::parse("/tile/63/000").unwrap().range(), None);
    }

    #[test]
    fn rejects_noncanonical_paths_without_wrapping_coordinates() {
        for path in [
            "/tile/entries/000",
            "/tile/00/000",
            "/tile/+0/000",
            "/tile/64/000",
            "/tile/0/0",
            "/tile/0/x000/001",
            "/tile/0/001/x234/067",
            "/tile/0/x001/x234/x067",
            "/tile/0/%30%30%30",
            "/tile/0/000/",
            "/tile/0/000.p",
            "/tile/0/000.p/0",
            "/tile/0/000.p/01",
            "/tile/0/000.p/256",
            "/tile/0/x999/x999/x999/x999/x999/x999/999",
        ] {
            assert_eq!(Tile::parse(path), None, "{path}");
        }
        assert_eq!(
            Tile::parse("/tile/0/x018/x446/x744/x073/x709/x551/615")
                .unwrap()
                .range(),
            None
        );
    }
}
